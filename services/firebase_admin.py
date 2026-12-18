# src/backend/services/firebase_admin.py

import firebase_admin
from firebase_admin import credentials
from core.config import settings
import os
import logging
import json

logger = logging.getLogger(__name__)


def _project_options(credential_project_id):
    configured_project_id = settings.FIREBASE_PROJECT_ID
    if (
        configured_project_id
        and credential_project_id
        and configured_project_id != credential_project_id
    ):
        raise ValueError("Firebase project ID does not match the service account")
    project_id = configured_project_id or credential_project_id
    return {"projectId": project_id} if project_id else {}


def initialize_firebase_admin():
    """
    Initializes the Firebase Admin SDK.
    It first tries to load credentials from an environment variable (for cloud deployments)
    and falls back to a local file (for local development).
    """
    # Check if the app is already initialized to prevent errors.
    if firebase_admin._apps:
        logger.info("Firebase Admin SDK already initialized.")
        return

    try:
        # --- Method 1: Environment Variable (for production/cloud) ---
        service_account_json_str = settings.FIREBASE_SERVICE_ACCOUNT_JSON
        if service_account_json_str:
            try:
                service_account_info = json.loads(service_account_json_str)
                cred = credentials.Certificate(service_account_info)
                firebase_admin.initialize_app(
                    cred, _project_options(service_account_info.get("project_id"))
                )
                logger.info("Firebase Admin SDK initialized successfully from environment variable.")
                return
            except json.JSONDecodeError:
                logger.error("Failed to parse FIREBASE_SERVICE_ACCOUNT_JSON. Ensure it's valid JSON.")
            except Exception as e:
                logger.error(f"Error initializing Firebase from env var: {e}")

        # --- Method 2: Local File (for local development) ---
        service_account_key_paths = []
        if settings.FIREBASE_SERVICE_ACCOUNT_FILE:
            service_account_key_paths.append(settings.FIREBASE_SERVICE_ACCOUNT_FILE)
        service_account_key_paths.extend(
            ("core/serviceAccountKey.json", "serviceAccountKey.json")
        )
        for service_account_key_path in service_account_key_paths:
            if os.path.exists(service_account_key_path):
                cred = credentials.Certificate(service_account_key_path)
                firebase_admin.initialize_app(
                    cred, _project_options(cred.project_id)
                )
                logger.info(f"Firebase Admin SDK initialized successfully using {service_account_key_path}.")
                return

        # If neither method works
        logger.error("Failed to initialize Firebase Admin SDK. No valid credentials found.")
        logger.error("Provide FIREBASE_SERVICE_ACCOUNT_JSON env var or place serviceAccountKey.json in core/.")

    except Exception as e:
        logger.error(f"An unexpected error occurred during Firebase initialization: {e}")
