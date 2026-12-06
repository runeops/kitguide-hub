import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ROOT } from "../helpers.ts";

const WEB = join(ROOT, "web");
const files = readdirSync(WEB, { recursive: true, encoding: "utf8" }).filter((f) => /\.(html|css|js|svg)$/.test(f));
const read = (f: string) => readFileSync(join(WEB, f), "utf8");

describe("web", () => {
  it.each(files.filter((f) => f !== "tokens.css"))("%s has no raw color outside tokens.css", (f) => {
    expect(read(f)).not.toMatch(/#[0-9a-f]{3,8}\b|\b(rgba?|hsla?)\(/i);
  });

  it.each(files)("%s loads nothing from a CDN or third party", (f) => {
    const text = read(f);
    expect(text).not.toMatch(/(src|href)\s*=\s*["']?(https?:)?\/\//i);
    expect(text).not.toMatch(/@import\s+(url\()?["']?(https?:)?\/\//i);
    expect(text).not.toMatch(/tailwind|shadcn/i);
  });

  it("consent page is a script-free placeholder linking tokens.css", () => {
    const html = read("consent/index.html");
    expect(html).not.toMatch(/<script/i);
    expect(html).toContain('href="../tokens.css"');
    expect(html).toMatch(/placeholder/i);
  });

  it("tokens.css is a marked placeholder holding named custom properties only", () => {
    const css = read("tokens.css");
    expect(css).toMatch(/PLACEHOLDER pending vendoring/);
    const declarations = css.replace(/\/\*[\s\S]*?\*\//g, "").match(/[\w-]+\s*:/g) ?? [];
    expect(declarations.length).toBeGreaterThan(0);
    for (const d of declarations) expect(d).toMatch(/^--/);
  });

  // miniflare is allowed only as the exact-pinned, test-only local D1 (H-03 packet decision 1).
  it("no Tailwind, shadcn, wrangler or vitest-pool-workers dependency; miniflare only as a pinned devDependency", () => {
    const lock = JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8")) as { packages: Record<string, unknown> };
    const names = Object.keys(lock.packages);
    expect(names.length).toBeGreaterThan(1);
    expect(names.filter((n) => /tailwind|shadcn|wrangler|vitest-pool-workers/i.test(n))).toEqual([]);
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { dependencies?: object; devDependencies: Record<string, string> };
    expect(pkg.dependencies).toBeUndefined();
    expect(pkg.devDependencies.miniflare).toMatch(/^\d+\.\d+\.\d+$/);
  });
});
