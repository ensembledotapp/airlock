Gem::Specification.new do |s|
  s.name        = "airlock-observe"
  s.version     = "0.1.0"
  s.summary     = "Zero-dependency Live Observations SDK for Ruby (TracePoint + safe path reads + PII redaction + OTLP)."
  s.authors     = ["Ensemble"]
  s.license     = "MIT"
  s.files       = Dir["lib/**/*.rb", "README.md"]
  s.require_paths = ["lib"]
  s.required_ruby_version = ">= 2.6.0"
end
