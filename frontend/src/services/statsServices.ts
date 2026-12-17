
import api from './api'
import type { DNSStats, DNSStatsSummary } from '../types/stats'

export const getStats = async (): Promise<DNSStats[]> => {
  const response = await api.get<DNSStats[]>('/api/stats')
  return response.data
}

export const getStatsSummary = async (): Promise<DNSStatsSummary> => {
  const response = await api.get<DNSStatsSummary>('/api/stats/summary')
  return response.data
}
