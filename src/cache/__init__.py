"""Caching module for SIEM platform."""
from src.cache.redis_cache import RedisCache, cache, cached

__all__ = ["RedisCache", "cache", "cached"]
