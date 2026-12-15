export function start(path?: string, command?: string): Promise<{
  url: string;
  token: string;
  close: () => Promise<void>;
}>;
