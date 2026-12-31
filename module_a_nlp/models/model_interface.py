"""
Abstract interface for threat classifier models.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, Optional

class BaseThreatClassifier(ABC):
    """
    Abstract Base Class for all Threat Classifier Backends.
    """

    @abstractmethod
    def predict(
        self,
        text: str,
        preprocessed_info: Dict[str, Any],
        context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Classify text and return a dictionary of raw category scores and matched evidence.

        Expected return dict layout:
        {
            "category_scores": {"bomb_threats": float, "death_threats": float, ...},
            "matched_keywords": {"phishing": ["kyc", "otp"], ...},
            "primary_category": str,
            "confidence": float,
            "backend_used": str
        }
        """
        pass
