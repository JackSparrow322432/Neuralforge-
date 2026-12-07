const { exec } = require("child_process");

function convert(file) {
  exec(`convert ${file} out.png`);
}
