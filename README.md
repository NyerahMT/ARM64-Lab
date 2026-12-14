# Self Made — native iOS visual foundation
An original first-person American home workshop / engineering life simulator. This isolated branch contains no Rackroom or MX Bikes content.

## Milestone 01: rendering benchmark
24 × 22 ft garage, 9 ft ceiling, open overhead door, window, built-in bench, imported CC0 workshop props, authored surface textures, daylight/night lighting and first-person movement. Godot 4.5.1 Mobile; public runners only. Internal SI units, all player-facing measurements imperial. No economy or manufacturing yet.
 
## Quality gates
- Fetch named licensed assets and verify file hashes where provided; no silent placeholder props.
- Import and run headless smoke checks.
- Render actual Mobile-renderer daylight and nighttime frames using software Vulkan.
- Publish PNGs and logs, not just screenshots of a mockup.
- Native unsigned iOS build only after the automated render gate passes. Human visual acceptance and physical-device performance remain separate gates.
- Do not expand scene scope until visual review.
 
## Local run
python3 tools/fetch_assets.py
godot --path game --editor
WASD / right mouse drag; N toggles night; mobile left drag moves and right drag looks. Day/night toggle in HUD.
 
## Credits
Poly Haven (https://polyhaven.com), CC0 asset downloads, attribution to their authors retained in generated asset manifest. Internal asset fetcher uses a distinct User-Agent. No live API in shipped game.

## V0.2 visual refinement
Imported painted wooden table repurposed as a starter workbench and bench vice; imperial prop scale, neutral-graded concrete/plaster (original maps unchanged), wood and grass-path materials, glazing, sash, sill, slab joints, outlets, task lighting and fence. Six mobile-rendered views with HUD. No trees, lathe, house or new gameplay yet. Software rendering is not proof of iOS GPU performance.

## V0.3: place before gameplay
A real residential setting assembled around a 24 × 22 ft starter garage, imported Ranch House and Suburban House Row from vinish.dev (CC BY 4.0; see in-game Credits and setting provenance), a residential street, sidewalk, large usable yard and pitched-roof workshop. Home is an exterior shell, not yet a playable interior; neighboring houses are backdrop outside the current walkable slice. Actual authored house assets required, no substitute boxes if unavailable. No gameplay expansion. Ten day/night review views and automated GLB integrity/mesh-budget checks. Layout and aesthetic acceptance require human review.

## V0.4: walkable grade and real grass
GLB inspected: imported street root +1.8 m, road local Y=0, local Z=14.175–20.175. Road aligned to shared grade rather than terrain block base. Original asset remains intact and decorative; controlled road collider below it. Seven-inch capsule step-up with head clearance and floor normal checks; regression fixtures for one, six and twelve inches. Original five-blade tuft geometry, 4 m chunks, deterministic jitter, three density bands, rooted wind and exclusion rectangles for hardscape. Real geometry out to 98 ft, texture-only beyond. No individual grass colliders or shadow casting. Twelve screenshot views include close grass; actual iPhone performance still to be measured.

## V0.5: art direction rather than content
Review of all twelve V0.4 renders identified pale, widely separated grass clumps, inconsistent surface palette, harsh overhead illumination and an exposed horizon. Replaced grass blade geometry with shorter thinner blades distributed across wider tufts (384 near-field blades/m² vs 180); distance-dependent density, explicit linear-color shader palette matched to graded ground, restrained wind. Coordinated warm daylight/cool sky, softer shadows, warmer workshop surfaces and light atmospheric fog. No gameplay expansion. This is an art experiment, not approved visual quality. Compare the same twelve actual views before acceptance. Existing collision and grass validation gates remain intact.

## V0.6: approved two-layer art direction
See ART_DIRECTION.md. Matte world surfaces, simplified imported material response, lower grass geometry density; original industrial lathe visual study with chamfered castings, controls, ways, chuck, carriage and dimensioned bore comparison. Inspection camera and exact dimension state; comparison overlay exaggerates only difference. Sixteen rendered views. No working machining simulation yet.

## V0.7: grounded, lived-in property
Continuous crowned road, tapered shoulders, flared graded driveway, panel joints and sidewalk; authored neighborhood bins and mailbox reused, a designated future construction pad, simple utility and landscaping details, pegboard, consumables and shop storage. Keep the lathe visual prototype and collision regression unchanged. New grade-ray tests and twenty screenshot angles. Visual acceptance and device performance remain manual gates.

## V0.8: first physical interaction and sound pass
Dedicated Interact button (E on desktop), crosshair-directed 2.65 m reach and wall occlusion; garage light switch, animated sectional door with occupied-opening protection, wrench carry and horizontal-surface placement, lathe inspection. Preview comparison appears only in work view. Original generated WAV ambience and Foley: crossfaded day/night and indoor/outdoor beds, localized electrical hum, surface-specific distance-triggered footsteps, switch, metal and door sounds. No recorded sound library, music or cutting simulation yet. Automated asset/interaction tests do not establish audible quality or iOS playback; validate on device.

## V0.8.1: tool scale and sectional door correction
Normalize the ratchet by its longest dimension to nine inches and rotate its thin axis vertically; use bounds-derived interaction volume and a closer carry pose. Replace independent panel interpolation with rigid connected segments on a vertical/quarter-circle/horizontal analytic track, real track mesh and per-panel moving collision. Tests check tool dimensions and 41 door poses, and captures include closed, mid-travel, open and held-tool views. No new game systems; actual device motion and tool readability remain manual review gates.

## V0.9: first playable shift and presentation
One-session starting balance $250 and a four-action onboarding loop (lights, ratchet pickup, workbench placement, lathe inspection), $75 reward once. Matte charcoal/cream/amber HUD, notebook with checklist and lighting preview, contextual reticle and faded prompt, inspection transition, original stylized gloved forearm and animated pickup, gentle distance-based camera sway, moving decorative trees, distant traffic bed and dog ambience, completion tone. Thirty-two render fixtures include notebook, completed checklist and held tool. Scope deliberately excludes persistent economy, new machines, photoreal assets, and real machining. Native playback and visual appeal require device review.

## V0.10 Night One
Starts inside the lit home garage at 7:42 PM with rain, positional boombox playing licensed CC0 blues, $250 and a used bare inline-four. Actual project preparation replaces the paid tutorial; inspection, four visual bore observations (not dimensional measurements), ratchet placement, parts/tool review. Added separate project bench, physical note, clipboard, oil can, old tire, box, original fictional posters/calendar, warm task lamp, rain particles outside and darker wet paving. No actual bore gauge, cutting, engine operation, money reward or save system yet. 38 CI views and explicit asset/scene/project regression gates. Assets: Poly Haven (CC0), Innerscene bare block (CC0), Ogrebane Rain in the Gutter Loop and LushoGames Jazzy blues (CC0); source links and checksums in generated manifests. Recorded audio transcoded on Linux; both original providers must be reachable for CI, no silent placeholders.

## V0.11 First customer
Fix Night One naming conflict (make_sign). Starter lathe removed from playable scene, retained as isolated smoke fixture. Phone contracts: Mike $35 flange cleaning; Dana $65 heavy grime after one completed job and $70 brush kit. One solvent charge on acceptance, $10 for two charges. Drop-off and orders instant for now. Physical customer station with 4 sectors: inspect each, hold to scrub visible contamination, verify each, return via phone. Payment gated by state, no duplicates; repeatable contracts. ConfigFile persists cash, inventory, active contract/sector state, project flags and radio setting; save at action boundaries and when leaving work. Original flange/brush meshes and generated scrub Foley. No measuring instrument, true surface wear, customer NPCs or actual machining implemented in this pass. Tests cover phase gates, purchase gating, two complete jobs, saved-state roundtrip and station geometry. Visual fixtures include dirty and cleaned sections and phone. Device validation pending.

## V0.11.1 Customer art integration
Correct typed-array assignment in contract initialization after run #15 regression failure. Import four licensed CC0 source assets: 3D Assets pipe flange and magnetic tray, Grab3D dustpan and hand brush set, Poly Haven cleaner tin. The source flange geometry replaces the annular proxy; normalized to 9-inch diameter with four spatial grime shader sectors, same ledger. The brush set is displayed at the station; use named brush meshes for animated tool when isolatable, otherwise retain explicit temporary animation proxy and log that decision. Direct CDN URLs, GLB format/triangle checks, source records and credits added. No device/visual acceptance until CI passes.

### Customer asset compatibility
Run #17 passed the two-contract ledger regression and renderer setup, but Godot rejected KHR_mesh_quantization on the flange/tray. Convert quantized originals with pinned glTF Transform before Godot import, verify triangle counts and float geometry accessors, retain separate original/converted SHA256 hashes. Abort CI immediately on importer errors; distinguish ledger and station regression failures. Brush-set asset has only a dustpan_body mesh according to source metadata; animated brush proxy remains until a suitable isolated sourced model is available.
