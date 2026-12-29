
import { useEffect, useRef, useState, useId } from "react";

import {
    deleteMediaAsset,
} from "../../services/mediaService";

import "./MediaDeleteModal.css";

export default function MediaDeleteModal({
    asset,
    onClose,
    onDeleted,
}) {
    const dialogRef = useRef(null);
    const titleId = useId();

    const [deleting, setDeleting] = useState(false);
    const [error, setError] = useState("");

    useEffect(() => {
        const dialog = dialogRef.current;

        dialog.showModal();

        return () => {
            dialog.close();
        };
    }, []);

    async function handleDelete() {
        if (deleting) return;

        setDeleting(true);
        setError("");

        try {
            await deleteMediaAsset(asset._id);
        } catch (error) {
            setError(
                error.response?.data?.message ||
                "Unable to delete media. Please try again."
            );

            setDeleting(false);
            return;
        }

        onDeleted();
        onClose();
    }

    return (
        <dialog
            ref={dialogRef}
            className="m4-delete-dialog"
            aria-labelledby={titleId}
            onCancel={(event) => {
                event.preventDefault();

                if (!deleting) {
                    onClose();
                }
            }}
        >
            <div className="m4-delete-content">
                <header className="m4-delete-header">
                    <div className="m4-delete-icon">
                        <svg
                            width="24"
                            height="24"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            strokeWidth="2"
                            strokeLinecap="round"
                            strokeLinejoin="round"
                            aria-hidden="true"
                        >
                            <path d="M3 6h18" />
                            <path d="M8 6V4h8v2" />
                            <path d="M5 6l1 14h12l1-14" />
                            <path d="M10 10v6" />
                            <path d="M14 10v6" />
                        </svg>
                    </div>

                    <h2 id={titleId}>
                        Delete media?
                    </h2>
                </header>

                <p className="m4-delete-description">
                    Are you sure you want to delete this
                    media file?
                </p>

                <div className="m4-delete-file">
                    <strong>{asset.filename}</strong>

                    <small>{asset.mimeType}</small>
                </div>

                <p className="m4-delete-warning">
                    This action is permanent and cannot
                    be undone.
                </p>

                {error && (
                    <div
                        className="error-message"
                        role="alert"
                    >
                        {error}
                    </div>
                )}

                <footer className="m4-delete-footer">
                    <button
                        type="button"
                        className="m4-button-secondary"
                        onClick={onClose}
                        disabled={deleting}
                        autoFocus
                    >
                        Cancel
                    </button>

                    <button
                        type="button"
                        className="m4-delete-confirm"
                        onClick={handleDelete}
                        disabled={deleting}
                    >
                        {deleting
                            ? "Deleting..."
                            : "Delete permanently"}
                    </button>
                </footer>
            </div>
        </dialog>
    );
}
