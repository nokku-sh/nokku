<script lang="ts">
	import { auth } from '#lib/api/auth.svelte.js';
	import { credentials } from '#lib/api/credential.svelte.js';
	import { registerPasskey } from '#lib/api/passkey.js';
	import { ensureFresh } from '#lib/api/step-up.js';
	import { user } from '#lib/api/user.svelte.js';
	import { OIDCIcon } from '#lib/assets/index.js';
	import { Badge } from '#lib/components/ext/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Skeleton } from '#lib/components/ui/skeleton/index.js';
	import { Spinner } from '#lib/components/ui/spinner/index.js';
	import * as Tooltip from '#lib/components/ui/tooltip/index.js';
	import type { OIDCIdentity } from '#lib/gen/nokku/v1/account_pb.js';
	import { formatTs } from '#lib/utils.js';
	import type { Timestamp } from '@bufbuild/protobuf/wkt';
	import { KeyRound, Mail, Plus } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';
	import { confirm } from '#lib/hooks/index.js';
	import PasskeysDialog from './PasskeysDialog.svelte';

	const all = credentials.all();
	const remove = credentials.remove();
	const options = auth.options();
	const me = user.self();

	const passkeys = $derived(all.data?.passkeys ?? []);
	const linked = $derived(all.data?.oidcIdentities ?? []);
	const scim = $derived(!!me.data?.scimManaged);

	// With email links on, a lost passkey is not a lockout. Otherwise the last method stays.
	const magicLink = $derived(options.data?.magicLink ?? false);
	const lastWay = $derived(!magicLink && passkeys.length + linked.length <= 1);

	const lastUsed = (used?: Timestamp) =>
		used ? `last used ${formatTs(used, 'relative')}` : 'not used yet';

	const providerName = (c: OIDCIdentity) =>
		options.data?.providers.find((p) => p.id === c.provider)?.name || c.provider;

	// Providers of this workspace the account has not signed in through yet.
	const linkable = $derived(
		(options.data?.providers ?? []).filter((p) => !linked.some((c) => c.provider === p.id))
	);

	async function link(provider: string) {
		const query = new URLSearchParams({ provider, return_to: '/profile/security' });
		if (await ensureFresh()) location.assign(`/oidc/link?${query}`);
	}

	let managing = $state(false);
	let adding = $state(false);

	async function addPasskey() {
		if (!window.PublicKeyCredential) {
			toast.error('Passkeys not supported', { description: 'Try a current browser.' });
			return;
		}
		adding = true;
		try {
			if (!(await ensureFresh())) return;
			await registerPasskey();
			toast.success('Passkey added');
			await all.refetch();
		} catch (error) {
			if (error instanceof DOMException && error.name === 'NotAllowedError') {
				toast.error('Cancelled', { description: 'The passkey prompt was closed or timed out.' });
			} else if (error instanceof DOMException && error.name === 'InvalidStateError') {
				toast.error('This key is already added');
			} else {
				toast.error('Adding failed', {
					description: error instanceof Error ? error.message : undefined
				});
			}
		} finally {
			adding = false;
		}
	}
</script>

<section class="flex flex-col gap-3">
	<h2 class="text-sm font-medium text-muted-foreground">Ways to sign in</h2>
	<div class="grid grid-cols-[repeat(auto-fit,minmax(15rem,1fr))] gap-3">
		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-2">
					<KeyRound class="size-4 text-primary" />
					Passkeys
					{#if passkeys.length}<span class="text-muted-foreground">{passkeys.length}</span>{/if}
				</Card.Title>
				<Card.Action><Badge variant="success">Phishing proof</Badge></Card.Action>
			</Card.Header>
			<Card.Content class="flex flex-col gap-1 text-muted-foreground">
				{#if all.isLoading}
					<Skeleton class="h-5 w-full" />
				{:else if passkeys.length}
					{#each passkeys.slice(0, 3) as pk (pk.id)}
						<p class="truncate">
							<span class="text-foreground">{pk.label || 'Passkey'}</span> · {lastUsed(
								pk.lastUsedAt
							)}
						</p>
					{/each}
					{#if passkeys.length > 3}<p>and {passkeys.length - 3} more</p>{/if}
					{#if passkeys.length === 1}
						<p class="mt-2 text-xs">
							Add a second one on another device, so losing this one never locks you out.
						</p>
					{/if}
				{:else}
					<p>
						No passkey yet. Use Touch ID, Windows Hello or a security key and skip the email link.
					</p>
				{/if}
			</Card.Content>
			<Card.Footer class="mt-auto min-h-11 gap-1 px-2 py-2">
				{#if passkeys.length}
					<Button size="sm" variant="ghost" onclick={() => (managing = true)}>Manage</Button>
				{/if}
				<Button size="sm" variant="ghost" class="ml-auto" onclick={addPasskey} disabled={adding}>
					{#if adding}<Spinner data-icon="inline-start" />{:else}<Plus
							data-icon="inline-start"
						/>{/if}
					Add passkey
				</Button>
			</Card.Footer>
		</Card.Root>

		{#if linked.length || linkable.length || scim}
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2">
						<OIDCIcon class="size-4 text-muted-foreground" />
						Single sign-on
					</Card.Title>
					{#if scim}<Card.Action><Badge variant="muted">SCIM</Badge></Card.Action>{/if}
				</Card.Header>
				<Card.Content class="flex flex-col gap-1 text-muted-foreground">
					{#each linked as a (a.id)}
						<p class="truncate">
							<span class="text-foreground">{providerName(a)}</span> · {lastUsed(a.lastUsedAt)}
						</p>
					{:else}
						<p>
							{scim
								? 'Your account is managed by your identity provider.'
								: 'Sign in through your identity provider once and it shows up here.'}
						</p>
					{/each}
				</Card.Content>
				{#if linked.length || linkable.length}
					<Card.Footer class="mt-auto min-h-11 flex-wrap gap-1 px-2 py-2">
						{#each linked as a (a.id)}
							<Tooltip.Root>
								<Tooltip.Trigger>
									{#snippet child({ props })}
										<span {...props}>
											<Button
												size="sm"
												variant="ghost"
												disabled={lastWay}
												onclick={() =>
													confirm({
														title: `Unlink ${providerName(a)}?`,
														description: 'You can link it again by signing in through it.',
														confirmText: 'Unlink',
														onConfirm: () => remove.mutateAsync({ id: a.id })
													})}
											>
												Unlink {providerName(a)}
											</Button>
										</span>
									{/snippet}
								</Tooltip.Trigger>
								{#if lastWay}
									<Tooltip.Content>Your only way in, add another method first.</Tooltip.Content>
								{/if}
							</Tooltip.Root>
						{/each}
						{#each linkable as p (p.id)}
							<Button size="sm" variant="ghost" onclick={() => link(p.id)}>
								Link {p.name || p.id}
							</Button>
						{/each}
					</Card.Footer>
				{/if}
			</Card.Root>
		{/if}

		{#if magicLink}
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2">
						<Mail class="size-4 text-muted-foreground" />
						Email link
					</Card.Title>
					<Card.Action><Badge variant="muted">Always on</Badge></Card.Action>
				</Card.Header>
				<Card.Content class="text-muted-foreground">
					Your fallback. Keep that inbox safe.
				</Card.Content>
				<Card.Footer class="mt-auto min-h-11 py-2 text-xs text-muted-foreground">
					Turned on for this workspace
				</Card.Footer>
			</Card.Root>
		{/if}
	</div>
</section>

<PasskeysDialog bind:open={managing} {adding} {lastWay} onadd={addPasskey} />
