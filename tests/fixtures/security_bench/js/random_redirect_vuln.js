function issueInvite() {
  const inviteCode = Math.random().toString(36).slice(2);
  return inviteCode;
}

router.get("/after-login", (req, res) => {
  res.redirect(req.query.next);
});
