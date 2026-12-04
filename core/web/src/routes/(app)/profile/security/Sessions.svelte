<script lang="ts">
	import { describeAgent } from '#lib/agent.js';
	import { session, sessionKindLabel, sessionMethodLabel } from '#lib/api/session.svelte.js';
	import { Badge } from '#lib/components/ext/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import * as Item from '#lib/components/ui/item/index.js';
	import { Skeleton } from '#lib/components/ui/skeleton/index.js';
	import { SessionKind } from '#lib/gen/nokku/v1/account_pb.js';
	import { UseClipboard } from '#lib/hooks/use-clipboard.svelte.js';
	import { formatTs, nkLoginCommand } from '#lib/utils.js';
	import { Check, Copy, LogOut, Monitor, Smartphone, Terminal } from '@lucide/svelte';
	import { confirm } from '#lib/hooks/index.js';

	const sessions = session.list();

	const revokeSession = session.revoke();

	const revokeOthers = session.revokeOthers();

	const otherSessions = $derived((sessions.data ?? []).filter((s) => !s.current));

	const kindIcon = (kind: SessionKind) =>
		kind === SessionKind.CLI ? Terminal : kind === SessionKind.DEVICE ? Smartphone : Monitor;

	const login = nkLoginCommand();
	const clipboard = new UseClipboard({ delay: 1500 });
</script>

<section class="flex flex-col gap-3">
	<div class="flex min-h-8 flex-wrap items-center justify-between gap-2">
		<h2 class="text-sm font-medium text-muted-foreground">Where you're signed in</h2>
		{#if otherSessions.length}
			<Button
				size="sm"
				variant="outline"
				disabled={revokeOthers.isPending}
				onclick={() =>
					confirm({
						title: 'Sign out everywhere else?',
						description: `Signs out ${otherSessions.length} ${otherSessions.length === 1 ? 'device' : 'devices'}. You stay signed in here.`,
						confirmText: 'Sign out',
						onConfirm: () => revokeOthers.mutateAsync({ ids: otherSessions.map((s) => s.id) })
					})}
			>
				<LogOut data-icon="inline-start" />
				Sign out everywhere else
			</Button>
		{/if}
	</div>
	<Card.Root class="gap-0 py-0">
		{#if sessions.isLoading}
			<Skeleton class="m-4 h-16" />
		{:else}
			<Item.Group class="divide-y">
				{#each sessions.data ?? [] as s (s.id)}
					{@const Icon = kindIcon(s.kind)}
					<Item.Root size="sm" class="rounded-none">
						<Item.Media variant="icon"><Icon /></Item.Media>
						<Item.Content>
							<Item.Title class="flex items-center gap-2">
								{s.userAgent ? describeAgent(s.userAgent) : sessionKindLabel(s.kind)}
								{#if s.current}<Badge variant="success">This device</Badge>{/if}
							</Item.Title>
							<Item.Description>
								{sessionKindLabel(s.kind)} · {sessionMethodLabel(s.method)}{s.ip
									? ` · ${s.ip}`
									: ''}
								· active {formatTs(s.lastSeenAt, 'relative', 'unknown')}
							</Item.Description>
						</Item.Content>
						<Item.Actions>
							{#if !s.current}
								<Button
									size="sm"
									variant="ghost"
									onclick={() =>
										confirm({
											title: 'Sign out this device?',
											description: 'It has to sign in again to get back in.',
											confirmText: 'Sign out',
											onConfirm: () => revokeSession.mutateAsync({ id: s.id })
										})}
								>
									Sign out
								</Button>
							{/if}
						</Item.Actions>
					</Item.Root>
				{/each}
			</Item.Group>
		{/if}
		<Card.Footer class="flex-wrap gap-x-3 gap-y-1 py-2 pr-2">
			<Terminal class="size-4 shrink-0 text-muted-foreground" />
			<span class="shrink-0 text-muted-foreground">Add a terminal</span>
			<code
				class="order-last basis-full pb-1 font-mono text-xs break-all sm:order-0 sm:min-w-0 sm:flex-1 sm:basis-0 sm:pb-0"
				>{login}</code
			>
			<Button size="sm" variant="ghost" class="ml-auto" onclick={() => clipboard.copy(login)}>
				{#if clipboard.copied}<Check data-icon="inline-start" />Copied{:else}<Copy
						data-icon="inline-start"
					/>Copy{/if}
			</Button>
		</Card.Footer>
	</Card.Root>
</section>
