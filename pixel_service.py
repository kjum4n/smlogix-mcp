"""Read-only PIXEL diagnostics and independent native build evidence."""
import configparser, os, tempfile, time, zipfile
from pathlib import Path

from core import U, digest, require, read as source
from library import local
from pixel_panel import LOCK, ident, lcd, read


def connect():
    import serial
    return serial.Serial('COM3',115200,stopbits=2,timeout=.45,write_timeout=.4)


def snapshot(port, expected):
    serial, project, constants = ident(port)
    require(serial == expected, 'Unexpected PIXEL serial: %d' % serial)
    model = read(port,65076,2)
    require(model == bytes([12,11,2,0]), 'Unexpected model: '+model.hex())
    alarm = int.from_bytes(read(port,65343,1),'big')
    rows = lcd(port)
    require(ident(port)==(serial,project,constants),'Controller changed during read')
    return dict(serial=serial, model='1211-02-0', port='COM3', address=1,
                project_crc=f'{project:08X}', constants_crc=f'{constants:08X}',
                system_alarm_word=alarm, lcd=rows)


def watch(expected, seconds):
    require(0<=seconds<=30,'Duration must be 0..30 seconds')
    with LOCK, connect() as port:
        initial=snapshot(port,expected)
        if not seconds:
            return initial
        start=time.monotonic()
        frames=[dict(ms=0,lcd=initial['lcd'])]
        samples=1
        while time.monotonic()-start < seconds:
            time.sleep(.10)
            rows=lcd(port)
            samples+=1
            if rows!=frames[-1]['lcd']:
                frames.append(dict(ms=round((time.monotonic()-start)*1000),lcd=rows))
        last=snapshot(port,expected)
        for key in ('project_crc','constants_crc'):
            require(initial[key]==last[key],'Program changed during observation')
        if last['lcd']!=frames[-1]['lcd']:
            frames.append(dict(ms=round((time.monotonic()-start)*1000),lcd=last['lcd']))
        return dict(controller=last, samples=samples+1, frames=frames,
                    scope='LCD changes only. Keypresses between samples may be missed.')


def preflight(path, sha256, expected):
    import build, pixel
    p, raw=source(local(path))
    require(p.suffix.lower()=='.psl' and digest(raw)==sha256,'PSL hash mismatch')
    pixel.channels(raw)
    require(U(raw,68)==115200,'Expected 115200 baud in project')
    before=watch(expected,0)
    with tempfile.TemporaryDirectory() as tmp:
        archive=Path(tmp)/'build.zip'
        result=build.compile_project(str(p),sha256,str(archive))
        require(result['passed'],'Build failed: '+str(result['errors']))
        with zipfile.ZipFile(archive) as z:
            cfg=configparser.ConfigParser(interpolation=None)
            cfg.read_string(z.read('load_files.crc').decode('cp1251'))
            checks={k:cfg.getint('Common',k) for k in ('Project','Const','EEPROM')}
    after=watch(expected,0)
    require(all(before[k]==after[k] for k in ('project_crc','constants_crc')),
            'Controller CRC changed during compilation')
    return dict(controller=after,source_sha256=sha256,code_sha256=result['code_sha256'],
                compiler=result['version'],build_crc=checks,
                constants_match=checks['Const']==int(after['constants_crc'],16),
                transfer_confirmed=False,
                scope='No upload. Project CRC formats differ. EEPROM CRC covers build defaults only.')


def report(pid):
    require(pid>0,'Expected positive SMLogix PID')
    path=Path(os.environ['LOCALAPPDATA'])/'SMLogix'/'logix.log'
    with path.open('rb') as f:
        f.seek(max(0,(path.stat().st_size-8388608)//2*2))
        lines=f.read(8388608).decode('utf-16le','replace').splitlines()
    events=[]
    for line in lines:
        if not line.startswith(str(pid)+' '):
            continue
        msg=line.partition(' - ')[2].strip()
        if msg in ('Load project...', 'Загрузка. Самое начало.'):
            events=[]
        if msg.startswith(('Загрузка.', 'Load project...', 'Тест связи с контроллером.', 'Сообщение:  Загрузка проекта.')):
            events.append(line.strip()[:250])
    require(events,'No load events for PID in recent log')
    text='\n'.join(events).lower()
    connected='запрос информации с контроллера - ok' in text
    stage='device_response' if connected else 'port_only' if 'загрузка. порт.' in text else 'unknown'
    return dict(pid=pid,stage=stage,finished='загрузка. завершение.' in text,
                transfer_confirmed=False,events=events[-25:],
                scope='Log evidence only. Neither 0x0 nor a device response proves programming.')
