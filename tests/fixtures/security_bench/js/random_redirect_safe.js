const crypto = require("crypto");

function issueInvite() {
  const inviteCode = crypto.randomBytes(16).toString("hex");
  return inviteCode;
}

router.get("/after-login", (req, res) => {
  res.redirect("/dashboard");
});
