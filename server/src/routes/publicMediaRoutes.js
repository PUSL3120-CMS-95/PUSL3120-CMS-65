const express = require("express");

const {
  streamPublicMediaAsset,
} = require("../controllers/mediaController");

const router = express.Router();

// Public access requires a valid signed URL
router.head("/:mediaId", streamPublicMediaAsset);
router.get("/:mediaId", streamPublicMediaAsset);

module.exports = router;