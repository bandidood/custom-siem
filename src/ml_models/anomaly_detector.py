"""Machine learning-based anomaly detection for SIEM."""
import pickle
from typing import Dict, List, Any, Optional, Tuple
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from datetime import datetime
from loguru import logger

from src.config import settings


class AnomalyDetector:
    """Detects anomalies in log data using machine learning."""
    
    def __init__(self) -> None:
        """Initialize anomaly detector with default models."""
        self.model_path = Path(settings.ml_model_path)
        self.model_path.mkdir(parents=True, exist_ok=True)
        
        self.isolation_forest: Optional[IsolationForest] = None
        self.scaler: Optional[StandardScaler] = None
        self.feature_names: List[str] = []
        self.threshold = settings.anomaly_threshold
        
        self._initialize_models()
    
    def _initialize_models(self) -> None:
        """Initialize or load pre-trained models."""
        model_file = self.model_path / "isolation_forest.pkl"
        scaler_file = self.model_path / "scaler.pkl"
        
        if model_file.exists() and scaler_file.exists():
            try:
                with open(model_file, "rb") as f:
                    self.isolation_forest = pickle.load(f)
                with open(scaler_file, "rb") as f:
                    self.scaler = pickle.load(f)
                logger.info("Loaded pre-trained anomaly detection models")
            except Exception as e:
                logger.error(f"Failed to load models: {e}")
                self._create_new_models()
        else:
            self._create_new_models()
    
    def _create_new_models(self) -> None:
        """Create new untrained models."""
        self.isolation_forest = IsolationForest(
            contamination=0.1,
            random_state=42,
            n_estimators=100,
            max_samples='auto'
        )
        self.scaler = StandardScaler()
        logger.info("Created new anomaly detection models")
    
    def extract_features(self, logs: List[Dict[str, Any]]) -> pd.DataFrame:
        """
        Extract numerical features from logs for ML processing.
        
        Args:
            logs: List of log dictionaries
            
        Returns:
            DataFrame with extracted features
        """
        features = []
        
        for log in logs:
            feature_dict = {
                'hour': self._extract_hour(log.get('timestamp')),
                'day_of_week': self._extract_day_of_week(log.get('timestamp')),
                'severity_encoded': self._encode_severity(log.get('severity', 'low')),
                'message_length': len(log.get('message', '')),
                'has_ip': 1 if log.get('ip_address') else 0,
                'has_user': 1 if log.get('user') else 0,
                'http_status': log.get('http_status', 0),
                'event_type_encoded': self._encode_event_type(log.get('event_type', 'log'))
            }
            features.append(feature_dict)
        
        df = pd.DataFrame(features)
        self.feature_names = list(df.columns)
        return df
    
    def train(self, logs: List[Dict[str, Any]]) -> None:
        """
        Train anomaly detection model on historical logs.
        
        Args:
            logs: List of historical log data
        """
        if len(logs) < 100:
            logger.warning("Insufficient data for training. Need at least 100 samples.")
            return
        
        logger.info(f"Training anomaly detector on {len(logs)} samples")
        
        features = self.extract_features(logs)
        
        # Scale features
        scaled_features = self.scaler.fit_transform(features)
        
        # Train isolation forest
        self.isolation_forest.fit(scaled_features)
        
        # Save models
        self._save_models()
        
        logger.info("Anomaly detection model trained successfully")
    
    def detect_anomalies(
        self,
        logs: List[Dict[str, Any]]
    ) -> List[Tuple[Dict[str, Any], float]]:
        """
        Detect anomalies in new log data.
        
        Args:
            logs: List of log dictionaries to analyze
            
        Returns:
            List of tuples (log, anomaly_score) for detected anomalies
        """
        if not logs:
            return []
        
        if self.isolation_forest is None or self.scaler is None:
            logger.warning("Models not trained. Cannot detect anomalies.")
            return []
        
        features = self.extract_features(logs)
        scaled_features = self.scaler.transform(features)
        
        # Get anomaly scores (-1 for outliers, 1 for inliers)
        predictions = self.isolation_forest.predict(scaled_features)
        scores = self.isolation_forest.score_samples(scaled_features)
        
        # Convert scores to 0-1 range (lower = more anomalous)
        normalized_scores = self._normalize_scores(scores)
        
        anomalies = []
        for i, (log, pred, score) in enumerate(zip(logs, predictions, normalized_scores)):
            if pred == -1 and score < self.threshold:
                anomalies.append((log, float(score)))
                logger.warning(
                    f"Anomaly detected: {log.get('message', 'unknown')[:50]}... "
                    f"(score: {score:.3f})"
                )
        
        return anomalies
    
    def _save_models(self) -> None:
        """Save trained models to disk."""
        model_file = self.model_path / "isolation_forest.pkl"
        scaler_file = self.model_path / "scaler.pkl"
        
        with open(model_file, "wb") as f:
            pickle.dump(self.isolation_forest, f)
        with open(scaler_file, "wb") as f:
            pickle.dump(self.scaler, f)
        
        logger.info(f"Models saved to {self.model_path}")
    
    def _extract_hour(self, timestamp: Optional[str]) -> int:
        """Extract hour from timestamp."""
        if not timestamp:
            return 0
        try:
            dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            return dt.hour
        except Exception:
            return 0
    
    def _extract_day_of_week(self, timestamp: Optional[str]) -> int:
        """Extract day of week from timestamp."""
        if not timestamp:
            return 0
        try:
            dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            return dt.weekday()
        except Exception:
            return 0
    
    def _encode_severity(self, severity: str) -> int:
        """Encode severity levels to numbers."""
        severity_map = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        return severity_map.get(severity.lower(), 1)
    
    def _encode_event_type(self, event_type: str) -> int:
        """Encode event types to numbers."""
        event_map = {
            "log": 1,
            "web_access": 2,
            "windows_event": 3,
            "authentication": 4,
            "network": 5
        }
        return event_map.get(event_type.lower(), 1)
    
    def _normalize_scores(self, scores: np.ndarray) -> np.ndarray:
        """Normalize anomaly scores to 0-1 range."""
        min_score = np.min(scores)
        max_score = np.max(scores)
        if max_score == min_score:
            return np.zeros_like(scores)
        return (scores - min_score) / (max_score - min_score)
