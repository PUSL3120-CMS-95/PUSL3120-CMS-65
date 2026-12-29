
const express = require("express");

const {
  uploadMediaAsset,
  listMediaAssets,
  getMediaAsset,
  previewMediaAsset,
  downloadMediaAsset,
  updateMediaAsset,
  deleteMediaAsset,
  generateSignedMediaUrl,
} = require("../controllers/mediaController");

const {
  authenticate,
} = require("../middleware/authMiddleware");

const {
  authorizeRoles,
} = require("../middleware/roleMiddleware");

const {
  uploadMedia,
  validateUploadedMedia,
} = require("../middleware/mediaUploadMiddleware");

const router = express.Router();

// All media endpoints require authentication
router.use(authenticate);

// List workspace media
router.get("/", listMediaAssets);

// Upload media
router.post(
  "/upload",
  authorizeRoles("admin", "editor"),
  uploadMedia,
  validateUploadedMedia,
  uploadMediaAsset
);

// Get single media asset
router.get("/:mediaId", getMediaAsset);

// Generate signed public media URL
router.get(
  "/:mediaId/signed-url",
  generateSignedMediaUrl
);

// Preview media
router.get(
  "/:mediaId/preview",
  previewMediaAsset
);

// Download media
router.get(
  "/:mediaId/download",
  downloadMediaAsset
);

// Update media metadata
router.patch(
  "/:mediaId",
  authorizeRoles("admin", "editor"),
  updateMediaAsset
);

// Delete media
router.delete(
  "/:mediaId",
  authorizeRoles("admin"),
  deleteMediaAsset
);

module.exports = router;
