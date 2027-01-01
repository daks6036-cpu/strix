// Fixture node server: reflected XSS + path traversal, stdlib only.
const http = require("http");
const fs = require("fs");
const path = require("path");
const url = require("url");

const server = http.createServer((req, res) => {
  const { pathname, query } = url.parse(req.url, true);
  if (pathname === "/x") {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<p>You searched for: " + (query.q || "") + "</p>");
  } else if (pathname === "/file") {
    const target = path.join(__dirname, query.path || "index.html");
    fs.readFile(target, "utf8", (err, data) => {
      if (err) { res.writeHead(404); res.end("missing"); }
      else { res.writeHead(200, { "Content-Type": "text/plain" }); res.end(data); }
    });
  } else {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("node fixture ok");
  }
});
const port = Number(process.env.PORT || 8080);
server.listen(port, "127.0.0.1");
