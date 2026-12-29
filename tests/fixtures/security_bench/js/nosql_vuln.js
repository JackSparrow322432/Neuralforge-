router.post("/login", async (req, res) => {
  const user = await User.findOne(req.body);
  if (!user) return res.status(401).end();
  res.json({ ok: true });
});

router.post("/register", async (req, res) => {
  const user = new User(req.body);
  await user.save();
  res.status(201).json({ id: user._id });
});
