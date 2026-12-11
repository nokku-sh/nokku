<script lang="ts">
	import * as AlertDialog from '#lib/components/ui/alert-dialog/index.js';
	import * as Field from '#lib/components/ui/field/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { Spinner } from '#lib/components/ui/spinner/index.js';
	import { ConfirmState, confirmState } from '#lib/hooks/index.js';
	import { TriangleAlert } from '@lucide/svelte';
	import CopyText from './CopyText.svelte';

	let { state = confirmState }: { state?: ConfirmState } = $props();

	const opts = $derived(state.options);
	const destructive = $derived(opts?.destructive ?? true);
	const canConfirm = $derived(
		!!opts &&
			(!opts.typeToConfirm || state.value === opts.typeToConfirm) &&
			(!opts.input || !!state.value)
	);
	const locked = $derived(!!state.pending && !opts?.abortable);
</script>

<AlertDialog.Root open={state.shown} onOpenChange={(open) => !open && state.cancel()}>
	<AlertDialog.Content
		interactOutsideBehavior={locked ? 'ignore' : 'close'}
		escapeKeydownBehavior={locked ? 'ignore' : 'close'}
	>
		<form
			class="contents"
			onsubmit={(e) => {
				e.preventDefault();
				if (canConfirm) void state.accept();
			}}
		>
			<AlertDialog.Header>
				{#if destructive}
					<AlertDialog.Media class="bg-destructive/10 text-destructive">
						<TriangleAlert />
					</AlertDialog.Media>
				{/if}
				<AlertDialog.Title>{opts?.title}</AlertDialog.Title>
				{#if opts?.description}
					<AlertDialog.Description>{opts.description}</AlertDialog.Description>
				{/if}
			</AlertDialog.Header>

			{#if opts?.typeToConfirm || opts?.input}
				<Field.Field>
					<Field.Label for="confirm-value">
						{#if opts.typeToConfirm}
							Type
							<CopyText value={opts.typeToConfirm} mono class="font-semibold text-foreground" />
							to confirm
						{:else}
							{opts.input?.label}
						{/if}
					</Field.Label>
					<Input
						id="confirm-value"
						type={opts.input?.type ?? 'text'}
						autocomplete="off"
						bind:value={state.value}
						placeholder={opts.typeToConfirm}
						disabled={!!state.pending}
					/>
				</Field.Field>
			{/if}

			<AlertDialog.Footer>
				<AlertDialog.Cancel type="button" disabled={locked}>Cancel</AlertDialog.Cancel>
				{#if opts?.alternative}
					<AlertDialog.Action
						type="button"
						variant="outline"
						disabled={!!state.pending}
						onclick={() => state.accept('alternative')}
					>
						{#if state.pending === 'alternative'}
							<Spinner data-icon="inline-start" />
						{/if}
						{opts.alternative.text}
					</AlertDialog.Action>
				{/if}
				<AlertDialog.Action
					type="submit"
					variant={destructive ? 'destructive' : 'default'}
					disabled={!canConfirm || !!state.pending}
				>
					{#if state.pending === 'confirm'}
						<Spinner data-icon="inline-start" />
					{/if}
					{opts?.confirmText ?? (destructive ? 'Delete' : 'Confirm')}
				</AlertDialog.Action>
			</AlertDialog.Footer>
		</form>
	</AlertDialog.Content>
</AlertDialog.Root>
