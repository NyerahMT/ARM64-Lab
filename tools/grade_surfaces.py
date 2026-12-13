"""Non-destructive CC0 texture grading."""
from pathlib import Path
from PIL import Image, ImageOps, ImageEnhance
import hashlib,json
root=Path(__file__).resolve().parents[1]/"game/assets/generated"
out=[]
for slug,black,white,contrast in [
    ("concrete_floor",(54,59,62),(194,199,199),.56),
    ("painted_plaster_wall",(130,134,132),(238,239,232),.43),
]:
    folder=root/slug
    source=next(p for p in (folder/"color.jpg",folder/"color.png") if p.exists())
    im=ImageEnhance.Contrast(Image.open(source).convert("L")).enhance(contrast)
    im=ImageOps.colorize(im,black=black,white=white)
    target=folder/"graded.png";im.save(target,optimize=True)
    out.append({"path":str(target.relative_to(root)),"source":str(source.relative_to(root)),"sha256":hashlib.sha256(target.read_bytes()).hexdigest(),"license":"CC0","operation":"luminance contrast and two-color grade"})
(root/"derived.json").write_text(json.dumps(out,indent=2))
print("SURFACE GRADE PASS",len(out))
