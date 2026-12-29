
import { useEffect, useRef, useState } from "react";

import "./MediaGallery.css";

export default function MediaPreviewModal({
    asset,
    previewUrl,
    onClose,
    onDownload,
    downloading,
    downloadError,
}) {
    const dialogRef = useRef(null);
    const [error, setError] = useState("");

    const isImage = asset.mimeType.startsWith("image/");
    const isVideo = asset.mimeType.startsWith("video/");

    useEffect(() => {
        const dialog = dialogRef.current;

        dialog.showModal();

        return () => {
            if (dialog.open) {
                dialog.close();
            }
        };
    }, []);

    return (
        <dialog
            ref={dialogRef}
            className="m4-preview-dialog"
            aria-label={`Preview ${asset.filename}`}
            onCancel={(event) => {
                event.preventDefault();
                onClose();
            }}
            onClick={(event) => {
                if (event.target === event.currentTarget) {
                    onClose();
                }
            }}
        >
            <div className="m4-modal-content">
                <header className="m4-modal-header">
                    <div>
                        <h2>Media preview</h2>
                        <p>{asset.filename}</p>
                    </div>

                    <button
                        type="button"
                        className="m4-modal-close"
                        aria-label="Close preview"
                        onClick={onClose}
                    >
                        &times;
                    </button>
                </header>

                <div className="m4-modal-media">
                    {error ? (
                        <p role="alert">{error}</p>
                    ) : (
                        <>
                            {isImage && (
                                <img
                                    src={previewUrl}
                                    alt={
                                        asset.altText ||
                                        asset.filename
                                    }
                                    onError={() =>
                                        setError(
                                            "Unable to display image."
                                        )
                                    }
                                />
                            )}

                            {isVideo && (
                                <video
                                    src={previewUrl}
                                    controls
                                    playsInline
                                    preload="metadata"
                                    aria-label={asset.filename}
                                    onError={() =>
                                        setError(
                                            "Video playback is unavailable."
                                        )
                                    }
                                />
                            )}
                        </>
                    )}
                </div>

                <footer className="m4-modal-footer">
                    <div className="m4-modal-info">
                        <p>
                            <strong>Type:</strong>{" "}
                            {asset.mimeType}
                        </p>

                        <p>
                            <strong>Folder:</strong>{" "}
                            {asset.folder || "General"}
                        </p>
                    </div>

                    <div className="m4-modal-actions">
                        <button
                            type="button"
                            className="m4-button-secondary"
                            onClick={onClose}
                        >
                            Close
                        </button>

                        <button
                            type="button"
                            className="m4-button"
                            onClick={onDownload}
                            disabled={downloading}
                        >
                            {downloading
                                ? "Downloading..."
                                : "Download original"}
                        </button>
                    </div>

                    {downloadError && (
                        <p
                            className="m4-action-error"
                            role="alert"
                        >
                            {downloadError}
                        </p>
                    )}
                </footer>
            </div>
        </dialog>
    );
}
