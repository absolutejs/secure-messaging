import type {
  SecureMessagingClient,
  SecureMessagingReceiveResult,
} from "../src";
export async function capture(client: SecureMessagingClient, cursor?: string) {
  const messages: SecureMessagingReceiveResult["messages"][number][] = [];
  const result = await client.receiveAndHandle(
    {
      kind: "read-only",
      handle: ({ message }) => {
        messages.push({
          kind: "application",
          message: structuredClone(message),
        });
        return [];
      },
    },
    cursor,
  );
  return { ...result, messages: [...messages, ...result.events] };
}
