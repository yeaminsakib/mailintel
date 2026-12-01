"""
core/correlation
Campaign clustering, mail flows and the campaign map.
"""
from __future__ import annotations

from .campaign_clustering import CampaignClusterer
from .models import Campaign

__all__ = ["Campaign", "CampaignClusterer"]
