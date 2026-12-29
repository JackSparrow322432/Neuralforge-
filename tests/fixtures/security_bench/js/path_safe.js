router.get("/children/:id/documents/:docId", requireAuth, async (req, res) => {
  const doc = await Document.findOne({ _id: String(req.params.docId), parentId: req.user.id });
  if (!doc) return res.status(404).end();
  res.sendFile(doc.storagePath);
});
