/**
 * TypeScript / JavaScript AST instrumentation transformer for Live Observations.
 * Uses the official TypeScript compiler AST (`ts.createSourceFile`) — zero regex fragility.
 * Wraps function declarations, class methods, and named arrow functions with a single O(1)
 * entry/return/throw guard (`globalThis.__airlockObserveEnter`).
 */
import ts from "typescript";

export interface TransformResult {
  code: string;
  instrumentedSymbols: string[];
}

function scriptKindOf(filePath: string): ts.ScriptKind {
  if (filePath.endsWith(".tsx")) return ts.ScriptKind.TSX;
  if (filePath.endsWith(".ts") || filePath.endsWith(".mts") || filePath.endsWith(".cts")) return ts.ScriptKind.TS;
  if (filePath.endsWith(".jsx")) return ts.ScriptKind.JSX;
  return ts.ScriptKind.JS;
}

interface Patch {
  start: number;
  end: number;
  replacement: string;
}

/**
 * Instruments function bodies in `source` so Live Observations can attach dynamically to any
 * top-level function, class method, or named arrow function without redeploying.
 */
export function instrumentSource(source: string, relativeModulePath: string): TransformResult {
  const normMod = relativeModulePath.replace(/\\/g, "/").replace(/^\.\//, "");
  const sf = ts.createSourceFile(normMod, source, ts.ScriptTarget.Latest, true, scriptKindOf(normMod));
  const patches: Patch[] = [];
  const symbols: string[] = [];

  const paramNames = (params: ts.NodeArray<ts.ParameterDeclaration>): string => {
    const exprs: string[] = [];
    for (const p of params) {
      if (ts.isIdentifier(p.name)) {
        exprs.push(p.dotDotDotToken ? `...${p.name.text}` : p.name.text);
      } else {
        exprs.push("undefined");
      }
    }
    return `[${exprs.join(", ")}]`;
  };

  const wrapBlock = (body: ts.Block, symbol: string, argsExpr: string, useThis: boolean) => {
    const inner = source.slice(body.getStart(sf) + 1, body.getEnd() - 1);
    const modLit = JSON.stringify(normMod);
    const symLit = JSON.stringify(symbol);
    const thisExpr = useThis ? "this" : "undefined";

    // Re-parse inner block statements to intercept direct `return` statements inside this function only (not nested functions).
    const returnPatches: Patch[] = [];
    const visitReturns = (node: ts.Node) => {
      if (
        ts.isFunctionDeclaration(node) ||
        ts.isFunctionExpression(node) ||
        ts.isArrowFunction(node) ||
        ts.isMethodDeclaration(node)
      ) {
        return; // Don't descend into nested functions!
      }
      if (ts.isReturnStatement(node)) {
        const s = node.getStart(sf) - (body.getStart(sf) + 1);
        const e = node.getEnd() - (body.getStart(sf) + 1);
        if (node.expression) {
          const exprText = source.slice(node.expression.getStart(sf), node.expression.getEnd());
          returnPatches.push({ start: s, end: e, replacement: `{ const __ar = (${exprText}); __ap?.onReturn(__ar); return __ar; }` });
        } else {
          returnPatches.push({ start: s, end: e, replacement: `{ __ap?.onReturn(undefined); return; }` });
        }
        return;
      }
      ts.forEachChild(node, visitReturns);
    };
    for (const stmt of body.statements) visitReturns(stmt);

    let patchedInner = inner;
    for (const p of returnPatches.sort((a, b) => b.start - a.start)) {
      patchedInner = patchedInner.slice(0, p.start) + p.replacement + patchedInner.slice(p.end);
    }

    const wrapped = `{ const __ap = globalThis.__airlockObserveEnter?.(${modLit}, ${symLit}, ${argsExpr}, ${thisExpr}); try { ${patchedInner}\n__ap?.onReturn(undefined); } catch (__ae) { __ap?.onThrow(__ae); throw __ae; } }`;
    patches.push({ start: body.getStart(sf), end: body.getEnd(), replacement: wrapped });
    symbols.push(symbol);
  };

  const visit = (node: ts.Node, className?: string) => {
    if (ts.isFunctionDeclaration(node) && node.name && node.body) {
      wrapBlock(node.body, node.name.text, paramNames(node.parameters), true);
      return;
    }
    if (ts.isClassDeclaration(node) && node.name) {
      for (const member of node.members) visit(member, node.name.text);
      return;
    }
    if (ts.isMethodDeclaration(node) && node.body && className && ts.isIdentifier(node.name)) {
      wrapBlock(node.body, `${className}.${node.name.text}`, paramNames(node.parameters), true);
      return;
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      if (ts.isArrowFunction(node.initializer) && ts.isBlock(node.initializer.body)) {
        wrapBlock(node.initializer.body, node.name.text, paramNames(node.initializer.parameters), false);
        return;
      }
      if (ts.isFunctionExpression(node.initializer) && node.initializer.body) {
        wrapBlock(node.initializer.body, node.name.text, paramNames(node.initializer.parameters), true);
        return;
      }
    }
    ts.forEachChild(node, (child) => visit(child, className));
  };

  visit(sf);
  if (patches.length === 0) return { code: source, instrumentedSymbols: [] };

  let out = source;
  for (const p of patches.sort((a, b) => b.start - a.start)) {
    out = out.slice(0, p.start) + p.replacement + out.slice(p.end);
  }
  return { code: out, instrumentedSymbols: symbols };
}

/** Vite / Rollup plugin for zero-config build-time Live Observation guards. */
export function createObserveVitePlugin(opts: { rootDir?: string; include?: RegExp } = {}) {
  const include = opts.include ?? /\.[cm]?[jt]sx?$/;
  const root = (opts.rootDir ?? process.cwd()).replace(/\\/g, "/").replace(/\/$/, "");
  return {
    name: "airlock-observe",
    transform(code: string, id: string) {
      if (id.includes("node_modules") || !include.test(id)) return null;
      const norm = id.replace(/\\/g, "/");
      const rel = norm.startsWith(`${root}/`) ? norm.slice(root.length + 1) : norm;
      const res = instrumentSource(code, rel);
      return res.instrumentedSymbols.length > 0 ? { code: res.code, map: null } : null;
    },
  };
}

/** esbuild plugin for zero-config build-time Live Observation guards. */
export function createObserveEsbuildPlugin(opts: { rootDir?: string; filter?: RegExp } = {}) {
  const filter = opts.filter ?? /\.[cm]?[jt]sx?$/;
  const root = (opts.rootDir ?? process.cwd()).replace(/\\/g, "/").replace(/\/$/, "");
  return {
    name: "airlock-observe",
    setup(build: {
      onLoad(
        options: { filter: RegExp },
        callback: (args: { path: string }) => Promise<{ contents: string; loader: string } | null | undefined>,
      ): void;
    }) {
      build.onLoad({ filter }, async (args) => {
        if (args.path.includes("node_modules")) return null;
        const { readFile } = await import("node:fs/promises");
        const source = await readFile(args.path, "utf8");
        const norm = args.path.replace(/\\/g, "/");
        const rel = norm.startsWith(`${root}/`) ? norm.slice(root.length + 1) : norm;
        const res = instrumentSource(source, rel);
        if (res.instrumentedSymbols.length === 0) return null;
        const ext = norm.split(".").pop() ?? "ts";
        const loader = ext === "tsx" ? "tsx" : ext === "jsx" ? "jsx" : ext === "ts" || ext === "mts" || ext === "cts" ? "ts" : "js";
        return { contents: res.code, loader };
      });
    },
  };
}

/** Webpack / Next.js loader function & config helper (`withAirlockObserve(nextConfig)`). */
export function createObserveWebpackLoader(opts: { rootDir?: string } = {}) {
  const root = (opts.rootDir ?? process.cwd()).replace(/\\/g, "/").replace(/\/$/, "");
  return function airlockObserveLoader(this: { resourcePath?: string }, source: string): string {
    const file = (this.resourcePath ?? "").replace(/\\/g, "/");
    if (!file || file.includes("node_modules")) return source;
    const rel = file.startsWith(`${root}/`) ? file.slice(root.length + 1) : file;
    const res = instrumentSource(source, rel);
    return res.instrumentedSymbols.length > 0 ? res.code : source;
  };
}
