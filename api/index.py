"""
Vercel serverless function wrapper for Flask app
"""
from app import app

# Export the Flask app for Vercel
def handler(request):
    return app(request)
