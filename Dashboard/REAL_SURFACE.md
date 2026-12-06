# Real Surface (v0.11.0)

Refinement of Control Surface: a single floating command bar replaces the
duplicate title and native home navigation chrome. Native navigation remains
visible on destination screens. Readouts use smaller, quieter typography,
display plates are matte and restrained, and only actionable controls retain
raised mechanical faces. Active repositories receive more spacing and a
slightly elevated surface. Search is not shown unnecessarily for small lists.

A single Core Motion device-motion stream runs at 24 Hz only on the active
Control Surface home view, stops when opening details or sheets or leaving the
foreground, and resets its reference orientation on restart. Low-pass-filtered,
bounded gravity changes move only the reflection lighting, not the text or
hit targets. No motion data is saved or transmitted. Orientation reflections
are opt-out, respect Reduce Motion and Reduce Transparency, and fall back to
static lighting if device motion is unavailable.

History rails accept taps, horizontal scrubbing and accessibility adjustments.
Selection feedback occurs only when a real run ID changes. The selected run
is shown inline, with a separate explicit action to open its details; no
workflow control or installation is triggered by inspecting history.
The loaded history is the source of all displayed outcomes. No API or signing
logic was changed. Visual quality, motion behavior, gesture coexistence,
battery cost and haptics require physical-device validation.
