const http = require("http");
const url = require("url");

function calculate(expression) {
  return eval(expression);
}

http
  .createServer((req, res) => {
    const query = url.parse(req.url, true).query;
    res.setHeader("Content-Type", "text/plain");
    res.end(String(calculate(query.expr || "1")));
  })
  .listen(3000);
