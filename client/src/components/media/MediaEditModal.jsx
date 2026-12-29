
import { useId, useState } from "react";

import {
    updateMediaAsset,
} from "../../services/mediaService";

import "./MediaEditModal.css";

export default function MediaEditModal({
    asset,
    onClose,
    onUpdated,
}) {
    const formId = useId();
    const [filename, setFilename] = useState(
        asset.filename || ""
    );

    const [altText, setAltText] = useState(
        asset.altText || ""
    );

    const [folder, setFolder] = useState(
        asset.folder || "General"
    );

    const [tags, setTags] = useState(
        (asset.tags || []).join(", ")
    );

    const [saving, setSaving] = useState(false);
    const [error, setError] = useState("");

    async function handleSubmit(event) {
        event.preventDefault();

        if (saving) return;

        setError("");

        const normalizedFolder = folder.trim();
        const normalizedAltText = altText.trim();
        const normalizedFilename = filename.trim();

        const normalizedTags = [
            ...new Set(
                tags
                    .split(",")
                    .map((tag) => tag.trim().toLowerCase())
                    .filter(Boolean)
            ),
        ];
        if (
            !normalizedFilename ||
            normalizedFilename.length > 255 ||
            /[<>:"/\\|?*]/.test(normalizedFilename) ||
            [".", ".."].includes(normalizedFilename) ||
            normalizedFilename.endsWith(".")
        ) {
            setError("Please enter a valid filename.");
            return;
}
        if (!normalizedFolder) {
            setError("Folder name is required.");
            return;
        }

        if (normalizedFolder.length > 100) {
            setError(
                "Folder name must not exceed 100 characters."
            );
            return;
        }

        if (normalizedAltText.length > 500) {
            setError(
                "Alt text must not exceed 500 characters."
            );
            return;
        }

        if (normalizedTags.length > 20) {
            setError("A maximum of 20 tags is allowed.");
            return;
        }

        if (
            normalizedTags.some((tag) => tag.length > 50)
        ) {
            setError(
                "Each tag must not exceed 50 characters."
            );
            return;
        }

        setSaving(true);

        let updatedAsset;

        try {
            updatedAsset = await updateMediaAsset(
                asset._id,
                {
                    filename: normalizedFilename,
                    altText: normalizedAltText,
                    folder: normalizedFolder,
                    tags: normalizedTags,
                }
            );
        } catch (error) {
            setError(
                error.response?.data?.message ||
                "Unable to update media details."
            );

            setSaving(false);
            return;
        }

        onUpdated(updatedAsset);
        onClose();
    }

    return (
        <div className="m4-edit-overlay">
            <section
                className="m4-edit-modal"
                role="dialog"
                aria-modal="true"
                aria-labelledby={`${formId}-title`}
                onKeyDown={(event) => {
                    if (event.key === "Escape" && !saving) {
                        onClose();
                    }
                }}
            >
                <header className="m4-edit-header">
                    <div>
                        <h2 id={`${formId}-title`}>
                            Edit media details
                        </h2>

                        <p>{asset.filename}</p>
                    </div>

                    <button
                        type="button"
                        className="m4-edit-close"
                        onClick={onClose}
                        disabled={saving}
                        aria-label="Close edit dialog"
                    >
                        {"\u00D7"}
                    </button>
                </header>

                <form onSubmit={handleSubmit}>
                    <div className="m4-edit-body">
                        <div className="m4-edit-field">
                            <label htmlFor={`${formId}-filename`}>
                                Filename
                            </label>

                            <input
                                id={`${formId}-filename`}
                                type="text"
                                value={filename}
                                onChange={(event) =>
                                    setFilename(event.target.value)
                                }
                                placeholder="Enter filename"
                                maxLength={255}
                                disabled={saving}
                                required
                            />

                            <small>
                                Keep the original file extension.
                                Maximum 255 characters.
                            </small>
                        </div>
                        <div className="m4-edit-field">
                            <label htmlFor={`${formId}-alt`}>
                                Alt text
                            </label>

                            <textarea
                                id={`${formId}-alt`}
                                value={altText}
                                onChange={(event) =>
                                    setAltText(event.target.value)
                                }
                                placeholder="Describe this media..."
                                maxLength={500}
                                rows={4}
                                disabled={saving}
                                autoFocus
                            />

                            <small>
                                {altText.length}/500 characters
                            </small>
                        </div>

                        <div className="m4-edit-field">
                            <label htmlFor={`${formId}-folder`}>
                                Folder
                            </label>

                            <input
                                id={`${formId}-folder`}
                                type="text"
                                value={folder}
                                onChange={(event) =>
                                    setFolder(event.target.value)
                                }
                                placeholder="General"
                                maxLength={100}
                                disabled={saving}
                                required
                            />
                        </div>

                        <div className="m4-edit-field">
                            <label htmlFor={`${formId}-tags`}>
                                Tags
                            </label>

                            <input
                                id={`${formId}-tags`}
                                type="text"
                                value={tags}
                                onChange={(event) =>
                                    setTags(event.target.value)
                                }
                                placeholder="nature, landscape, travel"
                                disabled={saving}
                            />

                            <small>
                                Separate tags using commas.
                                Maximum 20 tags.
                            </small>
                        </div>

                        {error && (
                            <div
                                className="error-message"
                                role="alert"
                            >
                                {error}
                            </div>
                        )}
                    </div>

                    <footer className="m4-edit-footer">
                        <button
                            type="button"
                            className="m4-button-secondary"
                            onClick={onClose}
                            disabled={saving}
                        >
                            Cancel
                        </button>

                        <button
                            type="submit"
                            className="m4-edit-save"
                            disabled={saving}
                        >
                            {saving
                                ? "Saving..."
                                : "Save changes"}
                        </button>
                    </footer>
                </form>
            </section>
        </div>
    );
}
