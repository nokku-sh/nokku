<script lang="ts">
	import { credentials } from '#lib/api/credential.svelte.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Dialog from '#lib/components/ui/dialog/index.js';
	import * as Item from '#lib/components/ui/item/index.js';
	import { Rename } from '#lib/components/ui/rename/index.js';
	import { Spinner } from '#lib/components/ui/spinner/index.js';
	import * as Tooltip from '#lib/components/ui/tooltip/index.js';
	import { formatTs } from '#lib/utils.js';
	import { KeyRound, Plus, Trash } from '@lucide/svelte';
	import { confirm } from '#lib/hooks/index.js';

	interface Props {
		open?: boolean;
		adding: boolean;
		/** Disables removing, the passkey is the account's only way in. */
		lastWay: boolean;
		onadd: () => void;
	}

	let { open = $bindable(false), adding, lastWay, onadd }: Props = $props();

	const all = credentials.all();
	const remove = credentials.remove();
	const rename = credentials.rename();

	const passkeys = $derived(all.data?.passkeys ?? []);
</script>

<Dialog.Root bind:open>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header>
			<Dialog.Title class="flex items-center gap-2">
				<span class="rounded-md bg-primary/10 p-1.5 text-primary"><KeyRound class="size-4" /></span>
				Passkeys
			</Dialog.Title>
			<Dialog.Description>
				Sign in with Touch ID, Windows Hello, a security key or your password manager. They only
				work on this site, so they can't be phished.
			</Dialog.Description>
		</Dialog.Header>

		{#if passkeys.length}
			<Item.Group class="divide-y rounded-lg border">
				{#each passkeys as pk (pk.id)}
					<Item.Root size="sm" class="rounded-none">
						<Item.Media variant="icon"><KeyRound /></Item.Media>
						<Item.Content>
							<Item.Title>
								<Rename
									this="span"
									value={pk.label || 'Passkey'}
									class="rounded-sm hover:bg-muted"
									onSave={(label) => rename.mutate({ id: pk.id, label })}
									validate={(v) => v.trim().length > 0}
								/>
							</Item.Title>
							<Item.Description>
								Added {formatTs(pk.createdAt, 'relative', 'a while ago')} · {pk.lastUsedAt
									? `last used ${formatTs(pk.lastUsedAt, 'relative')}`
									: 'not used yet'}
							</Item.Description>
						</Item.Content>
						<Item.Actions>
							<Tooltip.Root>
								<Tooltip.Trigger>
									{#snippet child({ props })}
										<span {...props}>
											<Button
												variant="ghost"
												size="icon-sm"
												aria-label={`Remove ${pk.label || 'passkey'}`}
												disabled={lastWay}
												onclick={() =>
													confirm({
														title: `Remove ${pk.label || 'this passkey'}?`,
														description: 'You can no longer sign in with it.',
														confirmText: 'Remove',
														onConfirm: () => remove.mutateAsync({ id: pk.id })
													})}
											>
												<Trash />
											</Button>
										</span>
									{/snippet}
								</Tooltip.Trigger>
								{#if lastWay}
									<Tooltip.Content>Your only way in, add another method first.</Tooltip.Content>
								{/if}
							</Tooltip.Root>
						</Item.Actions>
					</Item.Root>
				{/each}
			</Item.Group>
		{:else}
			<p class="text-sm text-muted-foreground">No passkey yet.</p>
		{/if}

		<Dialog.Footer>
			<Button onclick={onadd} disabled={adding}>
				{#if adding}<Spinner data-icon="inline-start" />{:else}<Plus
						data-icon="inline-start"
					/>{/if}
				Add passkey
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
