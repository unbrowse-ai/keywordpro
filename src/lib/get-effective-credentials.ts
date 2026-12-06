import 'server-only';

import { getApiCredentials } from '@/keyword-pro/credentials-db';
import { getSession } from './server';

async function resolveUserId(userId?: string) {
  if (userId) return userId;
  const session = await getSession();
  return session?.user?.id ?? null;
}

async function storedCredentials(userId?: string) {
  const resolvedUserId = await resolveUserId(userId);
  if (!resolvedUserId) return null;
  return getApiCredentials(resolvedUserId);
}

/** Resolve local Unbrowse node URL and optional agent token (stored setting or env). */
export async function getUnbrowseCredentials(userId?: string): Promise<{
  nodeUrl: string;
  agentToken: string;
  login: string;
  password: string;
}> {
  const creds = await storedCredentials(userId);
  const nodeUrl =
    creds?.dataforseoLogin?.trim() ||
    process.env.UNBROWSE_NODE ||
    process.env.UNBROWSE_URL ||
    'http://127.0.0.1:7788';
  const agentToken =
    creds?.dataforseoPassword?.trim() ||
    process.env.UNBROWSE_AGENT_TOKEN ||
    '';
  return { nodeUrl, agentToken, login: nodeUrl, password: agentToken };
}

export const getDataForSeoCredentials = getUnbrowseCredentials;
