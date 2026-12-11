const express = require('express');

const router = express.Router();

// Video lessons belong to the retired learning platform, not the owner-only store.
router.use((_req, res) => res.status(410).json({ error: 'واجهات الفيديو التعليمية لم تعد متاحة.' }));

module.exports = router;
