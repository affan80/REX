"use client";

// Breadcrumbs for the workspace shell (issue #306): derived from the current
// pathname, labels come from the navigation registry so every crumb names a
// real destination — no invented hierarchy.

import Link from "next/link";
import { usePathname } from "next/navigation";

import { labelForSegment } from "@/lib/navigation";

export function Breadcrumbs() {
  const pathname = usePathname();
  const segments = pathname.split("/").filter(Boolean);

  let walked = "";
  const crumbs = segments.map((segment) => {
    walked += `/${segment}`;
    return { href: walked, label: labelForSegment(segment) };
  });

  return (
    <nav className="shell__breadcrumbs" aria-label="Breadcrumb">
      <ol>
        <li>
          <Link href="/">REX</Link>
        </li>
        {crumbs.map((crumb, index) => (
          <li key={crumb.href}>
            <span aria-hidden="true" className="shell__breadcrumb-sep">
              /
            </span>
            {index === crumbs.length - 1 ? (
              <span aria-current="page">{crumb.label}</span>
            ) : (
              <Link href={crumb.href}>{crumb.label}</Link>
            )}
          </li>
        ))}
      </ol>
    </nav>
  );
}
