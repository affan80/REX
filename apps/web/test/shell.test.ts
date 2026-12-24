// Shell guard (issue #306): the navigation availability rule, enforced.
//   - every "live" nav item must point at a route that exists on disk;
//   - every "planned" item must carry a human-readable reason;
//   - no two items share a path;
//   - the collapsed monograms are unique so icon-only navigation stays
//     readable.
import { existsSync } from "node:fs";
import { describe, it } from "node:test";
import { strictEqual } from "node:assert";

import { NAV_GROUPS } from "../src/lib/navigation.ts";

const workspaceDir = new URL("../src/app/(workspace)", import.meta.url).pathname;

type RegistryItem = {
  path: string;
  status: string;
  reason?: string;
  monogram: string;
  label: string;
};

const allItems = NAV_GROUPS.flatMap((group) => group.items) as RegistryItem[];

describe("navigation registry (issue #306)", () => {
  it("links every live item to a route that exists on disk", () => {
    const live = allItems.filter((item) => item.status === "live").map((item) => item.path);
    strictEqual(live.length > 0, true, "the workspace needs at least one live destination");
    for (const path of live) {
      const routeFile = `${workspaceDir}${path}/page.tsx`;
      if (!existsSync(routeFile)) {
        throw new Error(`nav item ${path} is marked live but ${routeFile} does not exist`);
      }
    }
  });

  it("gives every planned item an explicit, non-empty reason", () => {
    for (const item of allItems) {
      if (item.status === "planned") {
        strictEqual(typeof item.reason, "string");
        strictEqual((item.reason as string).length > 10, true, `${item.path} lacks a reason`);
      }
    }
  });

  it("keeps paths unique across the whole registry", () => {
    const paths = allItems.map((item) => item.path);
    strictEqual(new Set(paths).size, paths.length);
  });

  it("keeps monograms unique (icon-only sidebar stays readable)", () => {
    const monograms = allItems.map((item) => item.monogram);
    strictEqual(new Set(monograms).size, monograms.length);
  });

  it("shows the account area nowhere: auth is not wired yet (#307)", () => {
    const labels = allItems.map((item) => item.label.toLowerCase());
    strictEqual(labels.includes("account"), false);
    strictEqual(labels.includes("sign out"), false);
  });
});
