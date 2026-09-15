"""Database models.

Stage 1 stores its persistence records in the MongoDB collections backed by
`apk_job` (job lifecycle/status) and `analysis_result` (cached results keyed
by APK SHA-256). Both wrappers expose sync PyMongo access for the Celery
worker and will gain async variants when later stages require them.
"""
