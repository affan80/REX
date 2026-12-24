// Next.js configuration for REX web app (issue #91).
// CSP headers, OIDC redirect, and security defaults.

/** @type {import('next').NextConfig} */
const nextConfig = {
  // Security headers (issue #91; CSP moved to src/middleware.ts in #305 —
  // the per-request nonce must be minted in middleware for Next.js's inline
  // bootstrap scripts, so the CSP cannot be a static header).
  // Static headers here also cover /_next/static assets the middleware skips.
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          {
            key: "X-Frame-Options",
            value: "DENY",
          },
          {
            key: "X-Content-Type-Options",
            value: "nosniff",
          },
          {
            key: "Referrer-Policy",
            value: "strict-origin-when-cross-origin",
          },
          {
            // The workstation needs none of these browser capabilities; every
            // feature is denied statically so it also covers /_next/static
            // responses the middleware matcher skips (issue #314).
            key: "Permissions-Policy",
            value:
              "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), midi=(), accelerometer=(), gyroscope=(), interest-cohort=()",
          },
        ],
      },
    ];
  },
};

export default nextConfig;
