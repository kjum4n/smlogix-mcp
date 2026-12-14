"""Read PIXEL 12 LCD and navigate only the paired temporary test application."""
import os,struct,time,threading

KEYS={'MENU':18001,'BACK':18002,'OK':18003,'UP':18004,'DOWN':18005}
LOCK=threading.Lock()
def paired(sn,project,constants):
 # Explicit opt-in for one isolated test program; never auto-pair from live reads.
 return (sn>0 and project>0 and
         os.environ.get('SMLOGIX_BENCH_PAIR','').upper()==f'{sn}:{project:08X}:{constants:08X}')

def crc(b):
 c=65535
 for x in b:
  c^=x
  for _ in range(8):c=(c>>1)^(40961 if c&1 else 0)
 return struct.pack('<H',c)
def frame(port,data,n):
 time.sleep(.005)
 if port.in_waiting:raise ValueError('Line busy')
 port.write(data+crc(data))
 b=port.read(n)
 if len(b)!=n or b[:2]!=data[:2] or crc(b)!=bytes(2):raise ValueError('No valid PIXEL response: '+b.hex())
 return b[:-2]
def read(port,address,count):
 b=frame(port,struct.pack('>BBHH',1,3,address,count),5+count*2)
 if b[2]!=count*2:raise ValueError('Invalid byte count')
 return b[3:]
def lcd(port):
 b=read(port,65024,40)
 s=b''.join(b[i:i+2][::-1] for i in range(0,80,2)).decode('cp1251','replace').replace('«','°')
 return [s[i:i+20] for i in range(0,80,20)]
def ident(port):
 a,b=struct.unpack('>HH',read(port,65298,2))
 c,d,e,f=struct.unpack('>4H',read(port,65070,4))
 return (a+(b<<16),c+(d<<16),e+(f<<16))
def pulse(port,key,trigger=False):
 # Zero only releases the strobe. No arbitrary register or key codes.
 h=struct.pack('>BBHH',1,16,1,1)
 if frame(port,h+struct.pack('>BH',2,KEYS[key]+(100 if trigger else 0) if key else 0),8)!=h:raise ValueError('Write acknowledgement mismatch')
def panel(key=None):
 import serial
 if key is not None and not os.environ.get('SMLOGIX_BENCH_PAIR'):
  raise ValueError('Bench navigation disabled')
 if key is not None and key not in KEYS:raise ValueError('Unknown navigation key')
 with LOCK,serial.Serial('COM3',115200,stopbits=2,timeout=.45,write_timeout=.4) as port:
  sn,pr,co=ident(port)
  before=lcd(port)
  result=dict(serial=sn,project=hex(pr),constants=hex(co),lcd=before,bench=paired(sn,pr,co))
  if key is None:return result
  if not result['bench']:raise ValueError('Not the paired bench project. No writes allowed.')
  if read(port,1,1)!=bytes(2):raise ValueError('Key already active')
  start=time.monotonic()
  try:
   pulse(port,key)
   time.sleep(.32)
   if lcd(port)!=before:raise ValueError('Display changed during key preparation')
   start=time.monotonic()
   pulse(port,key,True)
   row=before
   elapsed=None
   while time.monotonic()-start<.31:
    row=lcd(port)
    if row!=before and elapsed is None:elapsed=round((time.monotonic()-start)*1000)
    time.sleep(.012)
  finally:
   pulse(port,None)
  while elapsed is None and time.monotonic()-start<.85:
   row=lcd(port)
   if row!=before:elapsed=round((time.monotonic()-start)*1000);break
   time.sleep(.035)
  time.sleep(.15)
  after=lcd(port)
  if read(port,1,1)!=bytes(2):raise ValueError('Key release not confirmed')
  return dict(result,key=key,before=before,lcd=after,changed=after!=before,observed_ms=elapsed)
