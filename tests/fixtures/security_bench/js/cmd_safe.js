const { execFile } = require("child_process");

function convert(file) {
  execFile("convert", [file, "out.png"]);
}
