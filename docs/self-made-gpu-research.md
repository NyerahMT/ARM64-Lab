# GPU research backend: first capability gate

## Provenance and licensing
- TIG-specific SPH paper: DOI 10.1016/j.ijheatmasstransfer.2017.08.060 (December 2017). Scientific method reference only; source code license or availability not verified. No implementation copied.
- SPlisHSPlasH: https://github.com/InteractiveComputerGraphics/SPlisHSPlasH ; MIT per upstream, requires copyright and permission notice on copied code. Verify revision, dependencies and notices before vendoring. CPU/CUDA implementation is not a drop-in Metal backend. No dependency vendored in this change.
- Godot 4.5 RenderingDevice and compute documentation: https://docs.godotengine.org/en/4.5/tutorials/shaders/compute_shaders.html . Original dimensionless seven-point stencil; not a published weld model.

## Gate 1
A standalone three-dimensional conservative diffusion workload compares GPU results against an independent CPU implementation at 16 cubed, checks energy sum, positivity and finite outputs at 16, 32 and 64 cubed, and logs elapsed wall time for 16 dispatches with synchronization. Timings include submission and synchronization, exclude compilation/readback; not a rendered FPS prediction. No physical weld equations or material settings in the probe. CPU reference is checked by headless CI; Windows GPU probe runs on graphical runner and reports support independently. In-game WELD REVIEW > GPU TEST invokes the same workload. Local RenderingDevice or GPU shader compiler may be unavailable on actual iOS export; failure is a diagnostic result, not a reason to alter the production solver.

## Next gates
Confirm iOS compute path and measured performance. If local RenderingDevice is unsupported, evaluate renderer-thread global device or native Metal; keep existing simulation as fallback. Compare reusable research library licensing and validation cases before integrating independently validated physics. No existing bead or heat simulation is replaced by this commit. Avoid claiming real-world prediction or 60 FPS from a stencil benchmark.
