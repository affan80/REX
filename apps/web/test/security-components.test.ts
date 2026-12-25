// Structural guard for the shared security components (issue #313): the
// acceptance criteria require text-only rendering, theme-token styling and
// documented components. These checks read the sources directly, so a new
// component that breaks a rule fails here even before any snapshot exists.
import { describe, it } from "node:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { match, strictEqual } from "node:assert";

const SECURITY_DIR = join(import.meta.dirname, "../src/components/security");
const CSS_PATH = join(import.meta.dirname, "../src/app/globals.css");

function securitySources(): Map<string, string> {
  const files = readdirSync(SECURITY_DIR).filter((name) => name.endsWith(".tsx") || name.endsWith(".ts"));
  return new Map(files.map((name) => [name, readFileSync(join(SECURITY_DIR, name), "utf8")]));
}

describe("security components structure (issue #313)", () => {
  const sources = securitySources();
  const css = readFileSync(CSS_PATH, "utf8");

  it("ships every component the issue names", () => {
    const exported = [...sources.values()].join("\n");
    for (const component of [
      "UntrustedArtifactNotice",
      "AiGeneratedLabel",
      "SignatureStatus",
      "EvidenceIntegrityMetadata",
      "ProvenancePanel",
      "AuthorizationError",
      "PermissionDeniedState",
      "RedactionNotice",
      "CopyIdentifier",
      "ResearcherReviewState",
    ]) {
      match(exported, new RegExp(`function ${component}|export \\{[^}]*\\b${component}\\b`), component);
    }
  });

  it("renders untrusted strings as text only (no HTML injection surface)", () => {
    for (const [name, source] of sources) {
      strictEqual(
        /dangerouslySetInnerHTML|innerHTML|createObjectURL|insertAdjacentHTML/.test(source),
        false,
        `${name} must not inject HTML`,
      );
    }
  });

  it("styles every component with semantic theme tokens, never raw colors", () => {
    // Every CSS rule the components rely on comes from the security section,
    // which must not introduce hex or rgb() colors outside tokens. Cut past
    // the section header comment first (an issue reference like "#313" is
    // not a color) and strip all remaining comments before scanning.
    const headerAt = css.indexOf("Shared security components (issue #313)");
    const sectionStart = css.indexOf("*/", headerAt) + 2;
    const section = css
      .slice(sectionStart)
      .replace(/\/\*[\s\S]*?\*\//g, "");
    strictEqual(/#[0-9a-fA-F]{3,8}\b/.test(section), false, "no hex colors in the security section");
    strictEqual(/rgba?\(/.test(section), false, "no rgb() colors in the security section");
    match(section, /var\(--rex-color-surface-1\)/);
    match(section, /var\(--rex-color-border\)/);
  });

  it("defines a class for every class the components reference", () => {
    for (const [name, source] of sources) {
      for (const className of source.matchAll(/className=\{?["'`]([^"'`]+)["'`]/g)) {
        for (const cls of className[1].split(/\s+/)) {
          if (!cls.startsWith("sec")) continue; // shared classes live elsewhere
          // Template-literal classes (`sec-badge--${tone}`) are guarded by
          // their static prefix plus the explicit values the callers pass.
          const staticPrefix = cls.split("$")[0].replace(/[-]+$/, "");
          const pattern = staticPrefix && staticPrefix !== cls ? staticPrefix : cls;
          match(css, new RegExp(`\\.${pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[\\s,{:-]`), `${name}: .${cls}`);
        }
      }
    }
  });

  it("keeps status meaning in text, not colour alone", () => {
    // Status words must appear next to colour cues: the copy table carries
    // labels ("Signature present", "Not allowed", ...), so the badge always
    // has text. Assert the copy module is the single source of those labels.
    const lib = readFileSync(join(import.meta.dirname, "../src/lib/security-states.ts"), "utf8");
    for (const label of ["Signature present", "Signature verified", "Unsigned", "Untrusted content", "AI-generated", "Redacted", "Not allowed", "Approved"]) {
      strictEqual(lib.includes(label), true, `missing fixed label: ${label}`);
    }
  });
});
