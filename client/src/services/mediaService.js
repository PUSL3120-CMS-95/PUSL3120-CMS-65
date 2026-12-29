
import api from "./api";

// Get workspace media with search, filters and pagination
export async function getMediaAssets({
    search = "",
    type = "all",
    folder = "",
    tag = "",
    page = 1,
    limit = 20,
    sort = "newest",
    signal,
} = {}) {
    const response = await api.get("/media", {
        params: {
            search,
            type,
            folder,
            tag,
            page,
            limit,
            sort,
        },
        signal,
    });

    return response.data;
}

// Get a single media asset
export async function getMediaAsset(mediaId) {
    const response = await api.get(
        `/media/${encodeURIComponent(mediaId)}`
    );

    return response.data.data;
}

// Upload an image or video
export async function uploadMediaAsset(
    file,
    onProgress,
    signal
) {
    const formData = new FormData();

    formData.append("file", file);

    const response = await api.post(
        "/media/upload",
        formData,
        {
            headers: {
                "Content-Type": undefined,
            },

            signal,

            onUploadProgress: (event) => {
                if (event.total && onProgress) {
                    const percentage = Math.round(
                        (event.loaded * 100) / event.total
                    );

                    onProgress(percentage);
                }
            },
        }
    );

    return response.data.data;
}

// Get protected media preview as a Blob
export async function previewMediaAsset(
    mediaId,
    signal
) {
    const response = await api.get(
        `/media/${encodeURIComponent(mediaId)}/preview`,
        {
            responseType: "blob",
            signal,
        }
    );

    return response.data;
}

// Download protected media as a Blob
export async function downloadMediaAsset(
    mediaId,
    signal
) {
    const response = await api.get(
        `/media/${encodeURIComponent(mediaId)}/download`,
        {
            responseType: "blob",
            signal,
        }
    );

    return response.data;
}

// Update media metadata
export async function updateMediaAsset(
    mediaId,
    metadata
) {
    const response = await api.patch(
        `/media/${encodeURIComponent(mediaId)}`,
        metadata
    );

    return response.data.data;
}

// Delete a media asset
export async function deleteMediaAsset(mediaId) {
    const response = await api.delete(
        `/media/${encodeURIComponent(mediaId)}`
    );

    return response.data;
}

// Supported media types
export const ALLOWED_IMAGE_TYPES = [
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
];

export const ALLOWED_VIDEO_TYPES = [
    "video/mp4",
    "video/webm",
    "video/quicktime",
];

export const ALLOWED_MEDIA_TYPES = [
    ...ALLOWED_IMAGE_TYPES,
    ...ALLOWED_VIDEO_TYPES,
];

export const MAX_IMAGE_SIZE = 10 * 1024 * 1024;

export const MAX_VIDEO_SIZE = 50 * 1024 * 1024;

// Client-side file validation
export function validateMediaFile(file) {
    if (!file || file.size === 0) {
        return "Please select a valid media file.";
    }

    if (!ALLOWED_MEDIA_TYPES.includes(file.type)) {
        return "Unsupported media file type.";
    }

    if (
        ALLOWED_IMAGE_TYPES.includes(file.type) &&
        file.size > MAX_IMAGE_SIZE
    ) {
        return "Image size must not exceed 10 MB.";
    }

    if (
        ALLOWED_VIDEO_TYPES.includes(file.type) &&
        file.size > MAX_VIDEO_SIZE
    ) {
        return "Video size must not exceed 50 MB.";
    }

    return null;
}
