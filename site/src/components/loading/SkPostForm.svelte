<!-- PostForm.svelte before the page has read its machine: the form as it will stand, its boxes off and its count and
     button not known yet. -->
<script lang="ts">
  import Skeleton from '../Skeleton.svelte';

  interface Props {
    label: string;
    hint: string;
    input?: { label: string; hint: string };
    note?: string;
    examples?: [name: string, first: string, input: string][];
  }
  let { label, hint, input, note = '', examples }: Props = $props();
</script>

<section>
  <h2>Post a message</h2>
  {#if examples}
    <div class="chips">{#each examples as [name]}<button type="button" disabled>{name}</button>{/each}</div>
  {/if}
  <div class="row between">
    <label style="margin-bottom:4px">{label} <span class="soft"><Skeleton chars={17} /></span></label>
    {#if !examples}<label style="margin:10px 0 0"><input type="checkbox" disabled /> hex</label>{/if}
  </div>
  <textarea spellcheck="false" placeholder={hint} aria-label={label} disabled></textarea>
  {#if input}
    <!-- svelte-ignore a11y_label_has_associated_control -->
    <div class="row between"><label style="margin-bottom:0">{input.label}</label></div>
    <div style="margin-top:4px"><input type="text" spellcheck="false" placeholder={input.hint} aria-label={input.label} disabled /></div>
  {/if}
  <div style="margin-top:4px"><label>Ether sent with it <span class="unit-box"><input type="text" spellcheck="false" placeholder="none" aria-label="Ether sent with it" disabled /><span class="unit">Ether</span></span></label></div>
  <button type="button" class="primary wide-button sk" disabled>Post to Machine Inbox</button>
  {#if note}<p class="note">{note}</p>{/if}
</section>
