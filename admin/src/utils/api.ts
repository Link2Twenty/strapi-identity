import { getToken } from './tokenHelpers';

/** An error response from the plugin's API */
export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

/**
 * Sends a POST request to the plugin's API as the signed-in user
 * @param path the path after `/strapi-identity`
 * @param body the request body
 * @returns the `data` of the response
 * @throws {ApiError} if the server rejects the request
 */
export const post = async <T>(path: string, body: Record<string, unknown> = {}): Promise<T> => {
  const response = await fetch(`/strapi-identity${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', authorization: `Bearer ${getToken()}` },
    body: JSON.stringify(body),
  });
  const json = await response.json().catch(() => null);

  if (!response.ok) throw new ApiError(response.status, json?.error || response.statusText);

  return json?.data;
};
