const { escapeRegex, paging } = require('../utils/helpers');
// routes/audit.js
const express = require('express');
const router = express.Router();
const { protect, authorize } = require('../middleware/auth');
const { AuditLog } = require('../models/index');

router.use(protect, authorize('admin', 'registrar'));
router.get('/', async (req, res, next) => {
  try {
    const { module, action, userId, status, page: _p = 1, limit: _l = 10 } = req.query; const { page, limit } = paging(_p, _l);
    const query = {};
    if (module) query.module = String(module);
    if (action) query.action = { $regex: escapeRegex(action), $options: 'i' };
    if (userId && require('mongoose').isValidObjectId(userId)) query.user = String(userId);
    if (status) query.status = String(status);
    const logs = await AuditLog.find(query).sort({ createdAt: -1 }).skip((page-1)*limit).limit(Number(limit));
    const total = await AuditLog.countDocuments(query);
    res.json({ success: true, data: logs, pagination: { total, page: Number(page), pages: Math.ceil(total/limit) } });
  } catch (err) { next(err); }
});
module.exports = router;
