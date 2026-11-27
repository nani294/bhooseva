const mongoose = require('mongoose');
const escapeRegex = (s) => String(s ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const paging = (p, l) => {
  const limit = Math.min(Math.max(parseInt(l, 10) || 10, 1), 100);
  const page = Math.max(parseInt(p, 10) || 1, 1);
  return { page, limit };
};
// Atomic sequence (avoids duplicate IDs under concurrency)
const nextSeq = async (name, model) => {
  const col = mongoose.connection.collection('counters');
  const existing = await col.findOne({ _id: name });
  if (!existing) {
    const base = await mongoose.model(model).countDocuments();
    try { await col.insertOne({ _id: name, seq: base }); } catch (e) { if (e.code !== 11000) throw e; }
  }
  const r = await col.findOneAndUpdate({ _id: name }, { $inc: { seq: 1 } }, { returnDocument: 'after' });
  const doc = r && r.value !== undefined ? r.value : r;
  return doc.seq;
};
module.exports = { escapeRegex, paging, nextSeq };
