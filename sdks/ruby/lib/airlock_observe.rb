# frozen_string_literal: true

require "json"
require "net/http"
require "securerandom"
require "uri"

module AirlockObserve
  FORBIDDEN_SEGMENTS = %w[
    __proto__ prototype constructor __id__ __send__ send public_send eval instance_eval class_eval
    process env ENV globalThis
  ].freeze

  SENSITIVE_KEY_RE = /(pass(word|wd)?|secret|token|api[-_]?key|auth(orization)?|cookie|session|private[-_]?key|credential|email|phone|ssn|social[-_]?security|credit[-_]?card|card[-_]?number|cvv|iban)/i
  EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/
  JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/
  SECRET_PREFIX_RE = /\b(sk_(?:live|test)_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/
  CARD_RE = /\b(?:\d[ -]*?){13,19}\b/

  module SafeEval
    module_function

    def redact_string(val)
      val.to_s
        .gsub(JWT_RE, "[REDACTED_JWT]")
        .gsub(SECRET_PREFIX_RE, "[REDACTED_KEY]")
        .gsub(EMAIL_RE, "[REDACTED_EMAIL]")
        .gsub(CARD_RE, "[REDACTED_CARD]")
    end

    # Safely reads hashes, arrays, structs, and object ivars (`@field`) without ever invoking methods.
    def read_safe_path(ctx, path, max_depth = 8)
      parts = path.to_s.split(".").reject(&:empty?)
      return nil if parts.empty? || parts.length > max_depth

      cur = ctx
      parts.each do |seg|
        return nil if FORBIDDEN_SEGMENTS.include?(seg) || seg.start_with?("__")

        cur =
          if cur.is_a?(Hash)
            if cur.key?(seg)
              cur[seg]
            elsif cur.key?(seg.to_sym)
              cur[seg.to_sym]
            end
          elsif cur.is_a?(Array) && seg =~ /\A\d+\z/
            cur[seg.to_i]
          elsif cur.is_a?(Struct)
            sym = seg.to_sym
            cur.members.include?(sym) ? cur[sym] : nil
          elsif cur.instance_variable_defined?(:"@#{seg}")
            cur.instance_variable_get(:"@#{seg}")
          end
        return nil if cur.nil?
      end
      cur
    end

    def evaluate_predicates(ctx, predicates)
      Array(predicates).all? do |p|
        val = read_safe_path(ctx, p["path"])
        next false if p.key?("exists") && (!val.nil?) != !!p["exists"]
        next false if p.key?("eq") && val != p["eq"]
        next false if p.key?("neq") && val == p["neq"]
        next false if p.key?("gt") && (!val.is_a?(Numeric) || !(val > p["gt"]))
        next false if p.key?("gte") && (!val.is_a?(Numeric) || !(val >= p["gte"]))
        next false if p.key?("lt") && (!val.is_a?(Numeric) || !(val < p["lt"]))
        next false if p.key?("lte") && (!val.is_a?(Numeric) || !(val <= p["lte"]))
        next false if p.key?("contains") && (!val.is_a?(String) || !val.include?(p["contains"].to_s))
        next false if p.key?("startsWith") && (!val.is_a?(String) || !val.start_with?(p["startsWith"].to_s))

        true
      end
    end

    def capture_attributes(ctx, fields, redact_pii: true, extra_redact: [])
      extra = extra_redact.map(&:downcase)
      out = {}
      (fields || {}).each do |name, f|
        path = f["path"].to_s
        max_len = (f["maxLen"] || 256).to_i
        if redact_pii && (name.match?(SENSITIVE_KEY_RE) || path.match?(SENSITIVE_KEY_RE) || extra.include?(name.downcase))
          out[name] = "[REDACTED]"
          next
        end
        raw = read_safe_path(ctx, path)
        next if raw.nil?

        case f["type"]
        when "boolean"
          out[name] = !!raw
        when "number"
          out[name] = raw.to_f if raw.is_a?(Numeric)
        else
          s = raw.to_s
          s = redact_string(s) if redact_pii
          s = "#{s[0, max_len]}..." if s.length > max_len
          out[name] = s
        end
      end
      out
    end
  end

  class Runtime
    def initialize(
      service: "ruby-app",
      environment: "development",
      control_url: nil,
      otlp_endpoint: nil,
      api_key: nil,
      root_dir: Dir.pwd,
      enable_tracepoint: true,
      max_probe_cpu_ms_per_sec: 25.0,
      redact_attributes: []
    )
      @service = service
      @environment = environment
      @control_url = control_url ? control_url.sub(%r{/\z}, "") : nil
      @otlp_endpoint = (otlp_endpoint || control_url || "").sub(%r{/\z}, "")
      @api_key = api_key
      @root_dir = root_dir.to_s.tr("\\", "/").sub(%r{/\z}, "")
      @max_cpu_ms = max_probe_cpu_ms_per_sec
      @extra_redact = redact_attributes

      @mutex = Mutex.new
      @by_target = {}
      @by_symbol = {}
      @guards = {}
      @spans = []
      @logs = []
      @metrics = []
      @revision = -1
      @tracepoints = []

      poll_once if @control_url
      install_tracepoints if enable_tracepoint
    end

    def active_count
      @mutex.synchronize { @by_target.values.sum(&:length) }
    end

    def set_observations(records)
      by_target = {}
      by_symbol = {}
      Array(records).each do |rec|
        next unless rec["status"] == "active"

        target = rec.dig("spec", "target") || {}
        mod = normalize_mod(target["module"].to_s)
        sym = target["symbol"].to_s
        next if mod.empty? || sym.empty?

        key = "#{mod}##{sym}"
        (by_target[key] ||= []) << rec
        short = sym.split(".").last
        (by_symbol[short] ||= []) << [mod, rec]
      end
      @mutex.synchronize do
        @by_target = by_target
        @by_symbol = by_symbol
      end
    end

    def poll_once
      return unless @control_url

      uri = URI("#{@control_url}/api/observations/poll?service=#{URI.encode_www_form_component(@service)}&environment=#{URI.encode_www_form_component(@environment)}")
      req = Net::HTTP::Get.new(uri)
      req["Authorization"] = "Bearer #{@api_key}" if @api_key
      res = Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == "https", open_timeout: 3, read_timeout: 3) { |h| h.request(req) }
      return unless res.is_a?(Net::HTTPSuccess)

      data = JSON.parse(res.body)
      rev = data["revision"].to_i
      obs = data["observations"] || []
      if rev != @revision || active_count != obs.length
        @revision = rev
        set_observations(obs)
      end
    rescue StandardError
      nil
    end

    def flush
      spans, logs, metrics = @mutex.synchronize do
        s = @spans; @spans = []
        l = @logs; @logs = []
        m = @metrics; @metrics = []
        [s, l, m]
      end
      return if @otlp_endpoint.empty?

      res = resource_obj
      post_otlp("/v1/traces", { "resourceSpans" => [{ "resource" => res, "scopeSpans" => [{ "spans" => spans }] }] }) unless spans.empty?
      post_otlp("/v1/logs", { "resourceLogs" => [{ "resource" => res, "scopeLogs" => [{ "logRecords" => logs }] }] }) unless logs.empty?
      post_otlp("/v1/metrics", { "resourceMetrics" => [{ "resource" => res, "scopeMetrics" => [{ "metrics" => metrics }] }] }) unless metrics.empty?
    end

    def shutdown
      @tracepoints.each(&:disable)
      @tracepoints.clear
      flush
    end

    private

    def normalize_mod(p)
      s = p.to_s.tr("\\", "/")
      s = s.sub(%r{\A#{Regexp.escape(@root_dir)}/}, "") unless @root_dir.empty?
      s.sub(%r{\A\./}, "").sub(/\.rb\z/, "")
    end

    def match_active(path, sym)
      norm = normalize_mod(path)
      @mutex.synchronize do
        return [] if @by_target.empty?

        direct = @by_target["#{norm}##{sym}"]
        return direct if direct && !direct.empty?

        short = sym.to_s.split(".").last
        cands = @by_symbol[short] || []
        cands.each_with_object([]) do |(tmod, rec), acc|
          if norm == tmod || norm.end_with?("/#{tmod}") || tmod.end_with?("/#{norm}")
            acc << rec
          end
        end
      end
    end

    def install_tracepoints
      tp_call = TracePoint.new(:call) do |tp|
        active = match_active(tp.path, tp.method_id.to_s)
        next if active.empty?

        args = []
        begin
          b = tp.binding
          b.local_variables.each { |v| args << b.local_variable_get(v) }
        rescue StandardError
          # ignore if binding unavailable
        end

        entry = {
          method_id: tp.method_id,
          path: tp.path,
          active: active,
          args: args,
          trace_id: SecureRandom.hex(16),
          span_id: SecureRandom.hex(8),
          start_nano: now_nano,
          start_mono: Process.clock_gettime(Process::CLOCK_MONOTONIC)
        }
        (Thread.current[:__airlock_stack] ||= []) << entry

        active.each do |rec|
          if rec.dig("spec", "at") == "enter"
            eval_and_emit(rec["spec"], { "args" => args }, entry, entry[:start_nano], 0.0, false)
          end
        end
      end

      tp_ret = TracePoint.new(:return) do |tp|
        stack = Thread.current[:__airlock_stack]
        next if stack.nil? || stack.empty?
        next unless stack.last[:method_id] == tp.method_id && stack.last[:path] == tp.path

        entry = stack.pop
        end_nano = now_nano
        dur_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - entry[:start_mono]) * 1000.0
        entry[:active].each do |rec|
          at = rec.dig("spec", "at")
          if at == "return" || at == "span"
            eval_and_emit(rec["spec"], { "args" => entry[:args], "result" => tp.return_value }, entry, end_nano, dur_ms, false)
          end
        end
      end

      tp_call.enable
      tp_ret.enable
      @tracepoints = [tp_call, tp_ret]
    end

    def check_guard(spec)
      id = spec["id"].to_s
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @mutex.synchronize do
        st = (@guards[id] ||= { window_start: now, events: 0, cpu_ms: 0.0, tripped_until: 0.0 })
        return nil if st[:tripped_until] > now

        if now - st[:window_start] >= 1.0
          st[:window_start] = now
          st[:events] = 0
          st[:cpu_ms] = 0.0
        end
        max_ev = (spec["maxEventsPerSec"] || 50).to_i
        return nil if st[:events] >= max_ev

        st[:events] += 1
        st
      end
    end

    def eval_and_emit(spec, ctx, entry, end_nano, dur_ms, is_err)
      guard = check_guard(spec)
      return unless guard

      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      when_preds = spec["when"] || []
      return if !when_preds.empty? && !SafeEval.evaluate_predicates(ctx, when_preds)

      redact = spec.key?("redactPii") ? !!spec["redactPii"] : true
      captured = SafeEval.capture_attributes(ctx, spec["capture"], redact_pii: redact, extra_redact: @extra_redact)
      target = spec["target"] || {}
      attrs = {
        "airlock.observation.id" => spec["id"],
        "code.filepath" => target["module"].to_s,
        "code.function" => target["symbol"].to_s,
        "airlock.observation.at" => spec["at"].to_s
      }.merge(captured)
      otlp_attrs = encode_attrs(attrs)
      emit = spec["emit"] || {}

      @mutex.synchronize do
        if emit["span"]
          @spans << {
            "traceId" => entry[:trace_id],
            "spanId" => entry[:span_id],
            "name" => (emit["event"] || target["symbol"] || "observation").to_s,
            "kind" => 1,
            "startTimeUnixNano" => entry[:start_nano],
            "endTimeUnixNano" => end_nano,
            "status" => { "code" => is_err ? 2 : 1 },
            "attributes" => otlp_attrs
          }
        end
        if emit["event"]
          @logs << {
            "timeUnixNano" => end_nano,
            "severityText" => is_err ? "ERROR" : "INFO",
            "body" => { "stringValue" => emit["event"].to_s },
            "traceId" => entry[:trace_id],
            "spanId" => entry[:span_id],
            "attributes" => otlp_attrs
          }
        end
        if emit["metric"]
          m = emit["metric"]
          val = m["kind"] == "histogram" ? dur_ms : 1.0
          @metrics << {
            "name" => m["name"].to_s,
            "sum" => { "isMonotonic" => true, "dataPoints" => [{ "timeUnixNano" => end_nano, "asDouble" => val, "attributes" => otlp_attrs }] }
          }
        end
      end
    ensure
      if guard
        elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0
        @mutex.synchronize do
          guard[:cpu_ms] += elapsed_ms
          guard[:tripped_until] = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 30.0 if guard[:cpu_ms] > @max_cpu_ms
        end
      end
    end

    def encode_attrs(h)
      h.map do |k, v|
        val =
          if v == true || v == false
            { "boolValue" => v }
          elsif v.is_a?(Integer)
            { "intValue" => v.to_s }
          elsif v.is_a?(Float)
            { "doubleValue" => v }
          else
            { "stringValue" => v.to_s }
          end
        { "key" => k.to_s, "value" => val }
      end
    end

    def resource_obj
      {
        "attributes" => encode_attrs(
          "service.name" => @service,
          "deployment.environment.name" => @environment,
          "telemetry.sdk.name" => "airlock-observe-ruby",
          "telemetry.sdk.language" => "ruby"
        )
      }
    end

    def post_otlp(path, payload)
      uri = URI("#{@otlp_endpoint}#{path}")
      req = Net::HTTP::Post.new(uri)
      req["Content-Type"] = "application/json"
      req["Authorization"] = "Bearer #{@api_key}" if @api_key
      req.body = JSON.generate(payload)
      Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == "https", open_timeout: 3, read_timeout: 3) { |h| h.request(req) }
    rescue StandardError
      nil
    end

    def now_nano
      (Time.now.to_r * 1_000_000_000).to_i.to_s
    end
  end
end
