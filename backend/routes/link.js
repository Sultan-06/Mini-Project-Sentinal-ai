'use strict';

const { Router } = require('express');
const { checkLink } = require('../controllers/linkController');

const router = Router();

// POST /api/link/check
router.post('/check', checkLink);

module.exports = router;
