'use strict';

const { Router } = require('express');
const { checkMessage } = require('../controllers/messageController');

const router = Router();

// POST /api/message/check
router.post('/check', checkMessage);

module.exports = router;
