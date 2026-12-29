import { useEffect, useRef, useState } from "react";

import {
    previewMediaAsset,
    downloadMediaAsset,
} from "../../services/mediaService";

import MediaPreviewModal from "./MediaPreviewModal";
import MediaEditModal from "./MediaEditModal";
import MediaDeleteModal from "./MediaDeleteModal";

import "./MediaGallery.css";

function formatFileSize(bytes) {
    if (bytes >= 1024 * 1024) {
        return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    }

    return `${(bytes / 1024).toFixed(2)} KB`;
}

export default function MediaCard({
    asset,
    canEdit = false,
    canDelete = false,
    onUpdated,
    onDeleted,
}) {
    const [previewUrl, setPreviewUrl] = useState("");
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [retryKey, setRetryKey] = useState(0);

    const [previewOpen, setPreviewOpen] = useState(false);
    const [editOpen, setEditOpen] = useState(false);
    const [deleteOpen, setDeleteOpen] = useState(false);
    const [downloading, setDownloading] = useState(false);
    const [downloadError, setDownloadError] = useState("");

    const downloadController = useRef(null);
    const videoRef = useRef(null);

    const isImage = asset.mimeType.startsWith("image/");
    const isVideo = asset.mimeType.startsWith("video/");

    useEffect(() => {
        const controller = new AbortController();
        let objectUrl = "";

        async function loadPreview() {
            try {
                const blob = await previewMediaAsset(
                    asset._id,
                    controller.signal
                );

                if (controller.signal.aborted) return;

                objectUrl = URL.createObjectURL(blob);

                setPreviewUrl(objectUrl);
                setError("");
            } catch {
                if (!controller.signal.aborted) {
                    setError("Unable to load media preview.");
                }
            } finally {
                if (!controller.signal.aborted) {
                    setLoading(false);
                }
            }
        }

        loadPreview();

        return () => {
            controller.abort();

            if (objectUrl) {
                URL.revokeObjectURL(objectUrl);
            }
        };
    }, [asset._id, retryKey]);

    useEffect(() => {
        return () => {
            downloadController.current?.abort();
        };
    }, []);

    function retryPreview() {
        setLoading(true);
        setError("");
        setPreviewUrl("");
        setRetryKey((previous) => previous + 1);
    }

    function handleOpenPreview() {
        videoRef.current?.pause();
        setPreviewOpen(true);
    }

    async function handleDownload() {
        if (downloadController.current) return;

        const controller = new AbortController();
        downloadController.current = controller;

        setDownloading(true);
        setDownloadError("");

        let objectUrl = "";
        let link = null;

        try {
            const blob = await downloadMediaAsset(
                asset._id,
                controller.signal
            );

            if (controller.signal.aborted) return;

            objectUrl = URL.createObjectURL(blob);

            link = document.createElement("a");
            link.href = objectUrl;
            link.download = asset.filename;

            document.body.appendChild(link);
            link.click();
        } catch {
            if (!controller.signal.aborted) {
                setDownloadError(
                    "Unable to download media. Please try again."
                );
            }
        } finally {
            link?.remove();

            if (objectUrl) {
                const url = objectUrl;

                window.setTimeout(() => {
                    URL.revokeObjectURL(url);
                }, 1000);
            }

            if (downloadController.current === controller) {
                downloadController.current = null;
            }

            if (!controller.signal.aborted) {
                setDownloading(false);
            }
        }
    }

    return (
        <article className="m4-media-card">
            <div className="m4-media-preview">
                {loading && (
                    <div
                        className="m4-preview-placeholder"
                        role="status"
                    >
                        Loading preview...
                    </div>
                )}

                {error && (
                    <div className="m4-preview-placeholder">
                        <p>{error}</p>

                        <button
                            type="button"
                            className="m4-button-secondary"
                            onClick={retryPreview}
                        >
                            Retry
                        </button>
                    </div>
                )}

                {!loading && !error && previewUrl && isImage && (
                    <img
                        src={previewUrl}
                        alt={asset.altText || asset.filename}
                        loading="lazy"
                        onError={() =>
                            setError("Unable to display image.")
                        }
                    />
                )}

                {!loading && !error && previewUrl && isVideo && (
                    <video
                        ref={videoRef}
                        src={previewUrl}
                        controls
                        playsInline
                        preload="metadata"
                        aria-label={asset.filename}
                        onError={() =>
                            setError("Video playback is unavailable.")
                        }
                    />
                )}

                <span className="m4-media-type">
                    {isImage ? "Image" : "Video"}
                </span>
            </div>

            <div className="m4-media-card-body">
                <h3 title={asset.filename}>
                    {asset.filename}
                </h3>

                <p className="m4-media-file-info">
                    {asset.mimeType} {"\u00B7"}{" "}
                    {formatFileSize(asset.size)}
                </p>

                <div className="m4-media-details">
                    <p>
                        <strong>Folder:</strong>{" "}
                        {asset.folder || "General"}
                    </p>

                    <p>
                        <strong>Alt text:</strong>{" "}
                        {asset.altText || "Not provided"}
                    </p>
                </div>

                <div className="m4-media-tags">
                    {asset.tags?.length > 0 ? (
                        asset.tags.map((tag, index) => (
                            <span key={`${tag}-${index}`}>
                                {tag}
                            </span>
                        ))
                    ) : (
                        <small className="muted">No tags</small>
                    )}
                </div>

                
                <div className="m4-media-actions">
                    <button
                        type="button"
                        className="m4-button-secondary"
                        disabled={loading || !!error || !previewUrl}
                        onClick={handleOpenPreview}
                    >
                        Preview
                    </button>

                    <button
                        type="button"
                        className="m4-button-secondary"
                        disabled={downloading}
                        onClick={handleDownload}
                    >
                        {downloading
                            ? "Downloading..."
                            : "Download"}
                    </button>

                    {canEdit && (
                        <button
                            type="button"
                            className="m4-button-secondary"
                            onClick={() => {
                                videoRef.current?.pause();
                                setEditOpen(true);
                            }}
                        >
                            Edit details
                        </button>
                    )}
                    
                    
                </div>

                {downloadError && (
                    <p
                        className="m4-action-error"
                        role="alert"
                    >
                        {downloadError}
                    </p>
                )}
                
                {canDelete && (
                    <button
                        type="button"
                        className="m4-media-delete-button"
                        disabled={downloading}
                        onClick={() => {
                            videoRef.current?.pause();
                            setDeleteOpen(true);
                        }}
                    >
                        Delete
                    </button>
                )}
            </div>

                {previewOpen && (
                    <MediaPreviewModal
                        asset={asset}
                        previewUrl={previewUrl}
                        onClose={() => setPreviewOpen(false)}
                        onDownload={handleDownload}
                        downloading={downloading}
                        downloadError={downloadError}
                    />
                )}

                {editOpen && canEdit && (
                    <MediaEditModal
                        asset={asset}
                        onClose={() => setEditOpen(false)}
                        onUpdated={onUpdated}
                    />
                )}
                
                {deleteOpen && canDelete && (
                    <MediaDeleteModal
                        asset={asset}
                        onClose={() => setDeleteOpen(false)}
                        onDeleted={onDeleted}
                    />
                )}
        </article>
    );
}
