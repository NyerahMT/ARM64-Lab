"""Original deterministic Foley and ambience. No external samples or dependencies."""
import math, random, wave, array, pathlib, hashlib, json, sys
R=24000; TAU=2*math.pi
root=pathlib.Path(__file__).resolve().parents[1]/"game/assets/generated/audio"
root.mkdir(parents=True,exist_ok=True)
records=[]
def write(name,duration,fn,level=.75,loop=False,seed=1):
    rng=random.Random(seed);n=round(R*duration)
    values=[fn(i/R,i,rng) for i in range(n)]
    if loop:
        # Circular crossfade over the final 80 ms, keeping both endpoint slopes gentle.
        edge=min(round(.08*R),n//4)
        for i in range(edge):
            t=i/(edge-1);w=.5-.5*math.cos(math.pi*t)
            values[n-edge+i]=values[n-edge+i]*(1-w)+values[i]*w
    else:
        fade=min(round(.008*R),n//4)
        for i in range(fade):
            values[i]*=i/fade;values[n-1-i]*=i/fade
    peak=max(abs(x) for x in values)
    if peak<1e-7:raise ValueError(name+" silent")
    gain=level/peak
    pcm=array.array("h",(round(max(-1,min(1,x*gain))*32767) for x in values))
    if sys.byteorder!="little":pcm.byteswap()
    path=root/(name+".wav")
    with wave.open(str(path),"wb") as w:
        w.setnchannels(1);w.setsampwidth(2);w.setframerate(R);w.writeframes(pcm.tobytes())
    records.append(dict(name=name,seconds=duration,peak=round(level,3),sha256=hashlib.sha256(path.read_bytes()).hexdigest(),source="Original procedural Foley; no third-party audio"))
def smooth_noise(alpha):
    y=0.0
    def get(rng):
        nonlocal y
        y+=alpha*(rng.uniform(-1,1)-y);return y
    return get
low=smooth_noise(.006);mid=smooth_noise(.08)
write("wind",16,lambda t,i,r: (low(r)*.9+mid(r)*.16)*(0.63+.25*math.sin(TAU*t/8)+.12*math.sin(TAU*t/4)),.55,True,11)
def birds(t,i,r):
    out=0
    for start,f in [(1.1,2350),(1.32,2750),(1.60,2250),(5.5,2700),(5.8,3150),(10.2,1900),(10.46,2450),(13.1,2900),(13.34,2500)]:
        u=t-start
        if 0<=u<.16:
            env=math.sin(math.pi*u/.16)**2
            out+=env*(math.sin(TAU*(f*u+1050*u*u))+.18*math.sin(TAU*(2*f*u+1600*u*u)))
    return out
write("birds",16,birds,.42,True,2)
def cricket(t,i,r):
    phase=(t*2.1)%1
    pulse=max(0,math.sin(math.pi*min(1,phase/.38)))**2 if phase<.38 else 0
    return pulse*(.6+.4*math.sin(TAU*18*t)**2)*(math.sin(TAU*3900*t)+.25*math.sin(TAU*4400*t))
write("crickets",16,cricket,.37,True,3)
write("hum",8,lambda t,i,r:.65*math.sin(TAU*120*t)+.22*math.sin(TAU*240*t)+.07*math.sin(TAU*360*t),.20,True,4)
for surface in ("concrete","grass","gravel"):
    for k in range(3):
        filt=smooth_noise(.11 if surface=="concrete" else .42)
        def step(t,i,r):
            thud=math.sin(TAU*(77*t-31*t*t))*math.exp(-t*25)
            crunch=filt(r)*math.exp(-t*(18 if surface=="grass" else 24))
            heel=math.exp(-((t-.095)/.024)**2)*r.uniform(-1,1)
            if surface=="concrete":return .8*thud+.38*crunch+.17*heel
            if surface=="grass":return .28*thud+.82*crunch+.28*heel
            return .36*thud+.92*crunch+.55*heel
        write(f"step_{surface}_{k}",.29,step,.64,False,100+13*k+len(surface))
write("switch",.12,lambda t,i,r:r.uniform(-1,1)*math.exp(-t*78)+.32*math.sin(TAU*620*t)*math.exp(-t*38),.60)
write("metal",.55,lambda t,i,r:.43*r.uniform(-1,1)*math.exp(-t*56)+sum(math.sin(TAU*f*t)*math.exp(-t*d)*a for f,d,a in [(790,12,.42),(1370,9,.31),(2380,16,.23),(3260,24,.12)]),.62)
filt=smooth_noise(.12)
def door(t,i,r):
    env=min(1,t/.12,max(0,(2.3-t)/.18))
    motor=.3*math.sin(TAU*(81*t+1.4*t*t))+.13*math.sin(TAU*162*t)
    rattle=filt(r)*(.35+.4*max(0,math.sin(TAU*8*t))**5)
    stop=math.exp(-((t-2.13)/.045)**2)*r.uniform(-1,1)*.65
    return env*(motor+rattle)+stop
write("door",2.3,door,.60,False,99)
# Distant road wash: broad tire noise with passing low motor harmonics.
traffic_low=smooth_noise(.004);traffic_mid=smooth_noise(.035)
def traffic(t,i,r):
    motor=0.0
    for center,amp in [(4.5,.8),(13.2,.5),(20.1,.65)]:
        u=t-center
        env=math.exp(-(u/2.2)**2)
        motor+=amp*env*(.16*math.sin(TAU*(71*t-1.2*u*u))+.07*math.sin(TAU*(142*t-2.4*u*u)))
    return traffic_low(r)*.45+traffic_mid(r)*(.22+.6*abs(motor))+motor
write("traffic",24,traffic,.38,True,155)
def dog(t,i,r):
    out=0
    for start in [.12,.76]:
        u=t-start
        if 0<=u<.25:
            env=min(1,u/.016)*math.exp(-u*11)
            out+=env*(.62*math.sin(TAU*(160*u-85*u*u))+.28*math.sin(TAU*(320*u-130*u*u))+.15*r.uniform(-1,1))
    return out
write("dog",1.2,dog,.45,False,203)
def reward(t,i,r):
    out=0
    for start,f in [(0,440),(.10,554.37),(.22,659.25)]:
        u=t-start
        if u>=0:out+=min(1,u/.012)*math.exp(-u*9)*(math.sin(TAU*f*u)+.14*math.sin(TAU*f*2*u))
    return out
write("reward",.70,reward,.42,False,66)
scrub_noise=smooth_noise(.28)
write("scrub",.28,lambda t,i,r: scrub_noise(r)*math.sin(math.pi*t/.28)**2*(.7+.3*math.sin(TAU*24*t)),.38,False,82)
(root/"manifest.json").write_text(json.dumps(records,indent=2))
for rec in records:
    with wave.open(str(root/(rec["name"]+".wav")),"rb") as w:
        assert w.getframerate()==R and w.getnchannels()==1 and w.getsampwidth()==2
        assert w.getnframes()==round(R*rec["seconds"])
assert len(records)==20
print("AUDIO GENERATION PASS",len(records),"original WAV assets")
