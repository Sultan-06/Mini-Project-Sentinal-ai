'use strict';

const { Router } = require('express');
const upload = require('../middleware/upload');
const { checkImage } = require('../controllers/imageController');

const router = Router();

// POST /api/image/check  — multipart/form-data, field name: "image"
router.post('/check', upload.single('image'), checkImage);

module.exports = router;
