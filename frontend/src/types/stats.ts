
export interface DNSStats {
  id: number
  device_id: string
  timestamp: string
  total_queries: number
  allowed_queries: number
  blocked_queries: number
  cache_hits: number
  cache_misses: number
}

export interface DNSStatsSummary {
  total_queries: number
  allowed_queries: number
  blocked_queries: number
  block_percentage: number
  cache_hits: number
  cache_misses: number
  devices_count: number
}
