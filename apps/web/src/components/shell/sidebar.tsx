"use client";

// Sidebar, SidebarSection and SidebarItem for the REX workspace shell
// (issue #306). One <nav> element serves both the desktop sidebar and the
// narrow-screen drawer: CSS moves it, the shell only toggles classes.

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { Ref, ReactNode } from "react";

import { NAV_GROUPS, type NavItem as NavItemData } from "@/lib/navigation";

type SidebarProps = {
  collapsed: boolean;
  drawerOpen: boolean;
  onCollapseToggle: () => void;
  onDrawerClose: () => void;
  /** Attached so AppShell can move focus into the opened drawer. */
  navRef?: Ref<HTMLElement>;
};

export function Sidebar({ collapsed, drawerOpen, onCollapseToggle, onDrawerClose, navRef }: SidebarProps) {
  return (
    <nav
      ref={navRef}
      className={["shell__sidebar", collapsed ? "shell__sidebar--collapsed" : "", drawerOpen ? "shell__sidebar--drawer-open" : ""]
        .filter(Boolean)
        .join(" ")}
      aria-label="Primary"
      tabIndex={drawerOpen ? -1 : undefined}
    >
      <div className="shell__identity">
        <span className="shell__identity-mark" aria-hidden="true">
          R
        </span>
        <span className="shell__identity-name">REX</span>
        <span className="shell__identity-sub">Intelligence Workstation</span>
      </div>

      <div className="shell__nav-scroll">
        {NAV_GROUPS.map((group) => (
          <SidebarSection key={group.title} title={group.title} collapsed={collapsed}>
            {group.items.map((item) => (
              <SidebarItem key={item.path} item={item} onNavigate={onDrawerClose} />
            ))}
          </SidebarSection>
        ))}
      </div>

      <button
        type="button"
        className="shell__collapse-btn"
        onClick={onCollapseToggle}
        aria-pressed={collapsed}
        aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
      >
        {collapsed ? "\u2192" : "\u2190"}
      </button>
    </nav>
  );
}

export function SidebarSection({
  title,
  collapsed,
  children,
}: {
  title: string;
  collapsed: boolean;
  children: ReactNode;
}) {
  return (
    <div className="shell__nav-section">
      <h2 className="shell__nav-title" {...(collapsed ? { "aria-hidden": true } : {})}>
        {title}
      </h2>
      <ul className="shell__nav-list" aria-label={title}>
        {children}
      </ul>
    </div>
  );
}

type ItemProps = {
  item: NavItemData;
  onNavigate: () => void;
};

export function SidebarItem({ item, onNavigate }: ItemProps) {
  const pathname = usePathname();
  const active = item.status === "live" && pathname === item.path;

  const body = (
    <>
      <span className="shell__nav-monogram" aria-hidden="true">
        {item.monogram}
      </span>
      <span className="shell__nav-label">{item.label}</span>
      {item.status === "planned" ? <span className="shell__nav-badge">Planned</span> : null}
    </>
  );

  if (item.status !== "live") {
    // Explicit disabled/planned state (#306 availability rule): focusable so
    // keyboard users discover it, inert so it never looks operational.
    return (
      <li>
        <button
          type="button"
          className="shell__nav-item shell__nav-item--planned"
          aria-disabled="true"
          title={item.reason}
          onClick={(event) => event.preventDefault()}
        >
          {body}
        </button>
      </li>
    );
  }

  return (
    <li>
      <Link
        href={item.path}
        className={["shell__nav-item", active ? "shell__nav-item--active" : ""].filter(Boolean).join(" ")}
        aria-current={active ? "page" : undefined}
        onClick={onNavigate}
      >
        {body}
      </Link>
    </li>
  );
}
