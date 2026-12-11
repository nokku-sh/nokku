<script lang="ts">
	import { page } from '$app/state';
	import { user } from '#lib/api/user.svelte.js';
	import UserAvatar from '#lib/components/blocks/UserAvatar.svelte';
	import { Badge } from '#lib/components/ext/badge/index.js';
	import { routeFor, UserRoutes } from '#lib/components/layout/routes.js';
	import * as Tabs from '#lib/components/ui/tabs/index.js';
	import { roleIcon, roleLabel } from '#lib/roles.js';
	import { displayName, formatTs } from '#lib/utils.js';

	let { children } = $props();

	const me = user.self();
	const RoleIcon = $derived(roleIcon(me.data?.role));
</script>

<svelte:head>
	<title>{routeFor(page.url.pathname)?.title} · Nokku</title>
</svelte:head>

<header class="flex flex-col gap-4 border-b">
	<div class="flex min-w-0 items-center gap-4">
		<UserAvatar user={me.data} class="size-16" />
		<div class="flex min-w-0 flex-col gap-1">
			<h1 class="truncate text-2xl font-semibold tracking-tight">{displayName(me.data)}</h1>
			<p class="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
				<span class="truncate">{me.data?.email}</span>
				<Badge variant="secondary">
					<RoleIcon data-icon="inline-start" />
					{roleLabel(me.data?.role)}
				</Badge>
				since {formatTs(me.data?.createdAt, 'short')}
			</p>
		</div>
	</div>

	<!-- Manual activation, so arrow keys only move focus and Enter follows the link. -->
	<Tabs.Root value={page.url.pathname} activationMode="manual">
		<Tabs.List variant="line" aria-label="Account" class="-ml-1.5">
			{#each UserRoutes as r (r.url)}
				<Tabs.Trigger value={r.url}>
					{#snippet child({ props })}
						<a href={r.url} {...props}>
							<r.icon />
							{r.title}
						</a>
					{/snippet}
				</Tabs.Trigger>
			{/each}
		</Tabs.List>
	</Tabs.Root>
</header>

{@render children()}
