"""Application configuration management."""
from typing import Optional
from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""
    
    # Elasticsearch Configuration
    elasticsearch_host: str = Field(default="localhost", alias="ELASTICSEARCH_HOST")
    elasticsearch_port: int = Field(default=9200, alias="ELASTICSEARCH_PORT")
    elasticsearch_index_prefix: str = Field(default="siem", alias="ELASTICSEARCH_INDEX_PREFIX")
    
    # Kibana Configuration
    kibana_host: str = Field(default="localhost", alias="KIBANA_HOST")
    kibana_port: int = Field(default=5601, alias="KIBANA_PORT")
    
    # Application Configuration
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    api_host: str = Field(default="0.0.0.0", alias="API_HOST")
    api_port: int = Field(default=8000, alias="API_PORT")
    
    # Machine Learning Configuration
    ml_model_path: str = Field(default="./data/models", alias="ML_MODEL_PATH")
    ml_retrain_interval: int = Field(default=86400, alias="ML_RETRAIN_INTERVAL")
    anomaly_threshold: float = Field(default=0.75, alias="ANOMALY_THRESHOLD")
    
    # Security Configuration
    secret_key: str = Field(default="change-me-in-production", alias="SECRET_KEY")
    jwt_secret_key: str = Field(default="change-me-in-production-jwt", alias="JWT_SECRET_KEY")
    jwt_algorithm: str = Field(default="HS256", alias="JWT_ALGORITHM")
    jwt_expiration: int = Field(default=3600, alias="JWT_EXPIRATION")
    jwt_expiration_minutes: int = Field(default=60, alias="JWT_EXPIRATION_MINUTES")
    default_admin_password: str = Field(default="admin123", alias="DEFAULT_ADMIN_PASSWORD")
    
    # Alert Configuration
    alert_retention_days: int = Field(default=90, alias="ALERT_RETENTION_DAYS")
    max_alerts_per_query: int = Field(default=1000, alias="MAX_ALERTS_PER_QUERY")
    
    # Data Ingestion
    log_buffer_size: int = Field(default=1000, alias="LOG_BUFFER_SIZE")
    log_flush_interval: int = Field(default=10, alias="LOG_FLUSH_INTERVAL")
    
    # Performance
    worker_processes: int = Field(default=4, alias="WORKER_PROCESSES")
    max_connections: int = Field(default=100, alias="MAX_CONNECTIONS")
    
    # Alert Notifications
    smtp_host: Optional[str] = Field(default=None, alias="SMTP_HOST")
    smtp_port: int = Field(default=587, alias="SMTP_PORT")
    smtp_tls: bool = Field(default=True, alias="SMTP_TLS")
    smtp_user: Optional[str] = Field(default=None, alias="SMTP_USER")
    smtp_password: Optional[str] = Field(default=None, alias="SMTP_PASSWORD")
    smtp_from: Optional[str] = Field(default=None, alias="SMTP_FROM")
    smtp_to: Optional[str] = Field(default=None, alias="SMTP_TO")
    
    slack_webhook_url: Optional[str] = Field(default=None, alias="SLACK_WEBHOOK_URL")
    discord_webhook_url: Optional[str] = Field(default=None, alias="DISCORD_WEBHOOK_URL")
    custom_webhook_url: Optional[str] = Field(default=None, alias="CUSTOM_WEBHOOK_URL")
    webhook_url: Optional[str] = Field(default=None, alias="WEBHOOK_URL")  # Legacy alias
    
    # Redis Cache
    redis_host: str = Field(default="localhost", alias="REDIS_HOST")
    redis_port: int = Field(default=6379, alias="REDIS_PORT")
    redis_password: Optional[str] = Field(default=None, alias="REDIS_PASSWORD")
    redis_db: int = Field(default=0, alias="REDIS_DB")
    redis_ttl: int = Field(default=3600, alias="REDIS_TTL")
    
    class Config:
        """Pydantic configuration."""
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False


# Global settings instance
settings = Settings()
