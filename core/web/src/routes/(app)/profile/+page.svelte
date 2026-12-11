<script lang="ts">
	import { WorkspaceRole } from '#lib/gen/nokku/v1/access_pb.js';
	import { UserSchema } from '#lib/gen/nokku/v1/user_pb.js';
	import { credentials } from '#lib/api/credential.svelte.js';
	import { whenFresh } from '#lib/api/auth.svelte.js';
	import { user } from '#lib/api/user.svelte.js';
	import DangerZone from '#lib/components/sheets/DangerZone.svelte';
	import FormModal from '#lib/components/blocks/FormModal.svelte';
	import SaveStatus from '#lib/components/blocks/SaveStatus.svelte';
	import * as Alert from '#lib/components/ext/alert/index.js';
	import * as Field from '#lib/components/ui/field/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import * as InputGroup from '#lib/components/ui/input-group/index.js';
	import { Skeleton } from '#lib/components/ui/skeleton/index.js';
	import { confirm, useAutoSave, useDraft } from '#lib/hooks/index.js';
	import { Mail, MailQuestionMarkIcon } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	const me = user.self();
	const draft = useDraft(UserSchema, () => me.data);
	const model = $derived(draft.current);

	const updateProfile = user.updateProfile();
	const deleteAccount = user.deleteAccount();
	const requestEmailChange = user.requestEmailChange();
	const creds = credentials.all();
	// An identity provider owns the name and address of the accounts it signs in or provisions.
	const managed = $derived(!!me.data?.scimManaged || !!creds.data?.oidcIdentities.length);
	const isOwner = $derived(me.data?.role === WorkspaceRole.OWNER);

	let emailOpen = $state(false);
	let newEmail = $state('');

	async function submitEmailChange() {
		await requestEmailChange.mutateAsync({ newEmail });
		toast.success('Check your new inbox', {
			description: 'The address changes once you click the link we sent there.'
		});
		newEmail = '';
	}

	const autoSave = useAutoSave(() => updateProfile.mutateAsync({ name: model?.name }));

	function askDelete() {
		void whenFresh(
			() =>
				void confirm({
					title: 'Delete your account?',
					description:
						'This deletes your account and every grant you have here. This cannot be undone.',
					typeToConfirm: me.data?.email,
					onConfirm: () => deleteAccount.mutateAsync({})
				})
		);
	}
</script>

{#if !model}
	<Skeleton class="h-32 w-full rounded-xl" />
{:else}
	<section class="flex flex-col gap-3">
		<Field.Group class="grid gap-5 md:grid-cols-2">
			<Field.Field>
				<Field.Label for="profile-name">Name</Field.Label>
				<Input
					id="profile-name"
					bind:value={model.name}
					placeholder="Ada Lovelace"
					readonly={managed}
					oninput={() => autoSave.save()}
				/>
				<Field.Description>
					{managed
						? 'Your identity provider owns this name. Change it there.'
						: 'Shown to your teammates and in the audit log.'}
				</Field.Description>
			</Field.Field>
			<Field.Field>
				<Field.Label for="profile-email">Email</Field.Label>
				<InputGroup.Root>
					<InputGroup.Addon><Mail /></InputGroup.Addon>
					<InputGroup.Input id="profile-email" value={model.email} readonly />
					{#if !managed}
						<InputGroup.Addon align="inline-end">
							<InputGroup.Button onclick={() => whenFresh(() => (emailOpen = true))}
								>Change</InputGroup.Button
							>
						</InputGroup.Addon>
					{/if}
				</InputGroup.Root>
				<Field.Description>
					{managed
						? 'Your identity provider owns this address. Change it there.'
						: 'Your sign-in email. A change needs a click in the new inbox.'}
				</Field.Description>
			</Field.Field>
			{#if model.pendingEmail}
				<Alert.Root class="md:col-span-2">
					<MailQuestionMarkIcon />
					<Alert.Title>Waiting for {model.pendingEmail}</Alert.Title>
					<Alert.Description>
						Click the link we sent there to finish the change. Until then you sign in with your
						current address.
					</Alert.Description>
				</Alert.Root>
			{/if}
		</Field.Group>
		<SaveStatus state={autoSave.saveState} idleText="Changes save automatically" />
	</section>

	<FormModal
		bind:open={emailOpen}
		title="Change your email address"
		description="We send a link to the new address. Your current address gets a notice and can cancel the change."
		icon={Mail}
		submitLabel="Send the link"
		submitDisabled={!newEmail}
		onSubmit={submitEmailChange}
	>
		<Field.Field>
			<Field.Label for="new-email">New email</Field.Label>
			<Input
				id="new-email"
				type="email"
				autocomplete="email"
				bind:value={newEmail}
				placeholder="you@company.com"
				required
			/>
		</Field.Field>
	</FormModal>

	<DangerZone
		actions={[
			{
				title: 'Delete account',
				description: isOwner
					? 'The owner cannot leave. Transfer ownership to someone else first.'
					: 'Removes you from this workspace for good.',
				label: 'Delete',
				disabled: isOwner,
				onClick: askDelete
			}
		]}
	/>
{/if}
