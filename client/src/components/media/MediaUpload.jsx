
import { useEffect, useRef, useState } from "react";

import {
    ALLOWED_MEDIA_TYPES,
    validateMediaFile,
    uploadMediaAsset,
} from "../../services/mediaService";

import "./MediaUpload.css";

export default function MediaUpload({ onUploaded }) {
    const inputRef = useRef(null);
    const uploadController = useRef(null);

    const [file, setFile] = useState(null);
    const [uploading, setUploading] = useState(false);
    const [progress, setProgress] = useState(0);
    const [error, setError] = useState("");
    const [success, setSuccess] = useState("");
    const [dragging, setDragging] = useState(false);

    useEffect(() => {
        return () => uploadController.current?.abort();
    }, []);

    function selectFile(selectedFile) {
        if (uploadController.current) return;

        setError("");
        setSuccess("");
        setProgress(0);

        const validationError = validateMediaFile(selectedFile);

        if (validationError) {
            setFile(null);
            setError(validationError);

            if (inputRef.current) {
                inputRef.current.value = "";
            }

            return;
        }

        setFile(selectedFile);
    }

    function handleDrop(event) {
        event.preventDefault();
        setDragging(false);

        if (uploadController.current) return;

        if (event.dataTransfer.files.length !== 1) {
            setError("Please select one file at a time.");
            return;
        }

        selectFile(event.dataTransfer.files[0]);
    }

    function clearSelection() {
        setFile(null);
        setProgress(0);
        setError("");
        setSuccess("");

        if (inputRef.current) {
            inputRef.current.value = "";
        }
    }

    async function handleUpload() {
        if (!file || uploadController.current) return;

        const controller = new AbortController();
        uploadController.current = controller;

        setUploading(true);
        setProgress(0);
        setError("");
        setSuccess("");

        try {
            const asset = await uploadMediaAsset(
                file,
                (percentage) => {
                    if (!controller.signal.aborted) {
                        setProgress(percentage);
                    }
                },
                controller.signal
            );

            if (controller.signal.aborted) return;

            setProgress(100);
            setSuccess("Media uploaded successfully.");
            setFile(null);

            if (inputRef.current) {
                inputRef.current.value = "";
            }

            onUploaded?.(asset);
        } catch (error) {
            if (!controller.signal.aborted) {
                setError(
                    error.response?.data?.message ||
                    "Upload failed. Please try again."
                );
            }
        } finally {
            uploadController.current = null;

            if (!controller.signal.aborted) {
                setUploading(false);
            }
        }
    }

    return (
        <section className="management-panel m4-upload-panel">
            <h2>Upload media</h2>

            <p className="muted">
                Add images and videos to your workspace.
            </p>

            <input
                ref={inputRef}
                type="file"
                accept={ALLOWED_MEDIA_TYPES.join(",")}
                hidden
                disabled={uploading}
                onChange={(event) => {
                    const selectedFile = event.target.files?.[0];

                    if (selectedFile) {
                        selectFile(selectedFile);
                    }
                }}
            />

            <div
                className={`m4-dropzone ${dragging ? "is-dragging" : ""}`}
                onDragOver={(event) => {
                    event.preventDefault();

                    if (!uploading) {
                        setDragging(true);
                    }
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={handleDrop}
            >
                <svg
                    width="40"
                    height="40"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.5"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                >
                    <path d="M12 16V3M7 8L12 3L17 8" />
                    <path d="M3 15V21H21V15" />
                </svg>

                <h3>Drag and drop your media here</h3>

                <p className="muted">or select a file from your device</p>

                <button
                    type="button"
                    className="m4-button"
                    disabled={uploading}
                    onClick={() => inputRef.current?.click()}
                >
                    Browse files
                </button>

                <small>
                    JPG, PNG, WEBP, GIF — up to 10 MB
                </small>

                <small>
                    MP4, WEBM, MOV — up to 50 MB
                </small>
            </div>

            {file && (
                <div className="m4-selected-file">
                    <div>
                        <strong>{file.name}</strong>

                        <p className="muted">
                            {(file.size / (1024 * 1024)).toFixed(2)} MB
                        </p>
                    </div>

                    <button
                        type="button"
                        className="m4-button-secondary"
                        disabled={uploading}
                        onClick={clearSelection}
                    >
                        Remove
                    </button>
                </div>
            )}

            {uploading && (
                <div className="m4-upload-progress" role="status">
                    <div className="m4-progress-label">
                        <span>
                            {progress === 100
                                ? "Processing media..."
                                : "Uploading media..."}
                        </span>

                        <strong>{progress}%</strong>
                    </div>

                    <progress value={progress} max="100">
                        {progress}%
                    </progress>
                </div>
            )}

            {error && (
                <div className="error-message" role="alert">
                    {error}
                </div>
            )}

            {success && (
                <div className="m4-success-message" role="status">
                    {success}
                </div>
            )}

            <div className="m4-upload-actions">
                <button
                    type="button"
                    className="m4-button"
                    disabled={!file || uploading}
                    onClick={handleUpload}
                >
                    {uploading ? "Uploading..." : "Upload media"}
                </button>
            </div>
        </section>
    );
}
