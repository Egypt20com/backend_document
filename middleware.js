import { verifySession } from "./lib/session.js";

export const config = {
  matcher: ["/((?!api/login|login.html|favicon.ico).*)"],
};

export default async function middleware(request) {
  const url = new URL(request.url);
  const cookieHeader = request.headers.get("cookie") || "";
  const match = cookieHeader.match(/(?:^|;\s*)docs_session=([^;]+)/);
  const token = match ? decodeURIComponent(match[1]) : null;
  const secret = process.env.SESSION_SECRET;

  const valid = token && secret ? await verifySession(secret, token) : false;
  if (valid) return;

  const loginUrl = new URL("/login.html", request.url);
  loginUrl.searchParams.set("redirect", url.pathname + url.search);
  return Response.redirect(loginUrl, 302);
}
