// The navigation registry for the REX workspace shell (issue #306).
//
// AVAILABILITY RULE (#306): every item is either "live" — it links to an
// implemented route that exists on disk (enforced by test/shell.test.ts) — or
// "planned", in which case the sidebar renders an explicitly disabled item
// carrying the reason. A planned feature is never shown as working, and no
// fabricated data backs any destination.

export type NavStatus = "live" | "planned";

export type NavItem = {
  /** Sidebar monogram shown when the sidebar is collapsed. */
  monogram: string;
  label: string;
  /** Workspace path for live items; the planned path the item will take. */
  path: string;
  status: NavStatus;
  /** Required for planned items: why the destination is not implemented. */
  reason?: string;
};

export type NavGroup = {
  title: string;
  items: NavItem[];
};

export const NAV_GROUPS: NavGroup[] = [
  {
    title: "Workspace",
    items: [
      {
        monogram: "OV",
        label: "Overview",
        path: "/overview",
        status: "live",
      },
      {
        monogram: "PR",
        label: "Projects",
        path: "/projects",
        status: "planned",
        reason: "The projects API exists (issue #345); the directory screen that would list accessible projects is a planned follow-up — per-project routes stay reachable by URL.",
      },
    ],
  },
  {
    title: "Investigation",
    items: [
      {
        monogram: "AR",
        label: "Artifacts",
        path: "/artifacts",
        status: "planned",
        reason: "Artifact screens exist per project (/projects/{id}/upload); the projects directory screen is a planned follow-up — per-project routes stay reachable by URL.",
      },
      {
        monogram: "AN",
        label: "Analysis",
        path: "/analysis",
        status: "planned",
        reason: "No job lifecycle API exists yet.",
      },
      {
        monogram: "IN",
        label: "Intelligence",
        path: "/intelligence",
        status: "planned",
        reason: "No relationship or provenance API exists yet.",
      },
      {
        monogram: "EV",
        label: "Evidence",
        path: "/evidence",
        status: "planned",
        reason: "The evidence explorer exists per project (/projects/{id}/evidence); the projects directory screen is a planned follow-up — per-project routes stay reachable by URL.",
      },
      {
        monogram: "FD",
        label: "Findings",
        path: "/findings",
        status: "planned",
        reason: "No findings API or review model exists yet.",
      },
    ],
  },
  {
    title: "Intelligence assistance",
    items: [
      {
        monogram: "AC",
        label: "AI Council",
        path: "/ai-council",
        status: "planned",
        reason: "No AI orchestration, session or context contract exists yet.",
      },
    ],
  },
  {
    title: "Output",
    items: [
      {
        monogram: "RP",
        label: "Reports",
        path: "/reports",
        status: "planned",
        reason: "No report generation or export API exists yet.",
      },
    ],
  },
  {
    title: "Settings",
    items: [
      {
        monogram: "SE",
        label: "Settings",
        path: "/settings",
        status: "planned",
        reason: "Nothing to configure yet: no session, no connected services.",
      },
    ],
  },
];

/** Flat label lookup used by the breadcrumbs. */
export const NAV_LABELS: Map<string, string> = new Map(
  NAV_GROUPS.flatMap((group) => group.items.map((item) => [item.path, item.label] as const)),
);

export function labelForSegment(segment: string): string {
  if (NAV_LABELS.has(`/${segment}`)) return NAV_LABELS.get(`/${segment}`) as string;
  return segment.charAt(0).toUpperCase() + segment.slice(1);
}
