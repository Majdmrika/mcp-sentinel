/** Sert `dist/` comme la console, avec sa vraie politique de sécurité du navigateur. */
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";

const root = join(import.meta.dirname, "..", "dist");
const source = await readFile(
  join(import.meta.dirname, "..", "..", "backend", "api", "security.py"),
  "utf8",
);
const written = /"Content-Security-Policy": \(([\s\S]*?)\n {4}\)/.exec(source)?.[1];
const policy = [...(written ?? "").matchAll(/"([^"]*)"/g)].map(([, part]) => part).join("");
if (!policy.startsWith("default-src 'none'")) {
  throw new Error("Politique de sécurité introuvable dans backend/api/security.py");
}

const TYPES = {
  ".css": "text/css",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript",
  ".woff2": "font/woff2",
};

createServer(async (request, response) => {
  const path = normalize(new URL(request.url ?? "/", "http://essai").pathname);
  const asset = path.includes("assets");
  if (path.startsWith("api", 1)) {
    response.writeHead(404).end();
    return;
  }
  const file = join(root, asset ? path : "index.html");
  const content = await readFile(file).catch(() => null);
  if (content === null) {
    response.writeHead(404).end();
    return;
  }
  response
    .writeHead(200, {
      "Content-Type": TYPES[extname(file)] ?? "application/octet-stream",
      "Content-Security-Policy": policy,
      "X-Content-Type-Options": "nosniff",
    })
    .end(content);
}).listen(Number(process.argv[2]), "127.0.0.1");
