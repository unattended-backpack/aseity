<!-- The page's heading and status line as it loads (index.astro), before its script has run: as Site.svelte and
     StatusBar.svelte draw them until the wallet and the chain have answered. -->
<script lang="ts">
  import { CAP } from '../../lib/shape';
  import Skeleton from '../Skeleton.svelte';
  import Theme from '../Theme.svelte';
  import SkChips from './SkChips.svelte';
</script>

<header class="top">
  <h1 id="title-sk">Aseity<small>ontological execution</small></h1>
  <div class="tools">
    <Theme />
    <div class="panel-of"><button type="button" id="account"><Skeleton chars={11} /></button></div>
  </div>
</header>
<div class="status">
  <span class="chain node"><span class="dot"></span><Skeleton chars={19} /><button type="button" class="link off" tabindex="-1">Set Node</button></span>
  <span class="chain operator"><span class="dot"></span><Skeleton chars={23} /><button type="button" class="link off" tabindex="-1">Set Operator</button></span>
  <span class="contents" data-sk-at="machine"><SkChips count={CAP.chips} /></span>
  <span class="hub"><span class="mono"><Skeleton chars={42} /></span><span class="sk icon-sk"></span></span>
</div>
<nav class="back" data-sk-at="machine"><a href="#/">← All machines</a></nav>
