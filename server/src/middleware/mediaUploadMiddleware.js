
const multer = require("multer");

const {
  MAX_VIDEO_SIZE,
  isAllowedMimeType,
  validateMediaFile,
} = require("../services/mediaValidationService");

const upload = multer({
  storage: multer.memoryStorage(),

  limits: {
    fileSize: MAX_VIDEO_SIZE,
    files: 1,
    fields: 10,
    fieldSize: 16 * 1024,
    parts: 11,
  },

  fileFilter: function (req, file, callback) {
    if (!isAllowedMimeType(file.mimetype)) {
      const error = new Error("Unsupported media type");
      error.statusCode = 415;

      return callback(error);
    }

    callback(null, true);
  },
}).single("file");

function uploadMedia(req, res, next) {
  upload(req, res, function (error) {
    if (error) {
      if (error instanceof multer.MulterError) {
        if (error.code === "LIMIT_FILE_SIZE") {
          return res.status(413).json({
            success: false,
            message: "File exceeds the maximum upload size",
          });
        }

        return res.status(400).json({
          success: false,
          message: "Invalid media upload request",
        });
      }

      if (error.statusCode === 415) {
        return res.status(415).json({
          success: false,
          message: error.message,
        });
      }

      return next(error);
    }

    if (!req.file) {
      return res.status(400).json({
        success: false,
        message: "Media file is required",
      });
    }

    next();
  });
}

async function validateUploadedMedia(req, res, next) {
  try {
    req.mediaInfo = await validateMediaFile(req.file);

    next();
  } catch (error) {
    if ([400, 413, 415].includes(error.statusCode)) {
      return res.status(error.statusCode).json({
        success: false,
        message: error.message,
      });
    }

    next(error);
  }
}

module.exports = {
  uploadMedia,
  validateUploadedMedia,
};
