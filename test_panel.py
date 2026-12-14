"""Offline checks for PIXEL LEDs, bench pairing and loader diagnostics."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pixel_panel as panel
import pixel_service as service
from server import commands
from simulator import load_model


class PanelTests(unittest.TestCase):
    def test_bench_disabled_and_mismatch(self):
        with patch.dict(os.environ, {'SMLOGIX_BENCH_PAIR': ''}), patch('serial.Serial') as serial:
            with self.assertRaisesRegex(ValueError, 'disabled'):
                panel.panel('UP')
            serial.assert_not_called()
            os.environ['SMLOGIX_BENCH_PAIR'] = '123:0000000A:0000000B'
            self.assertTrue(panel.paired(123, 10, 11))
            with patch.object(panel, 'ident', return_value=(123, 10, 12)), patch.object(panel, 'lcd', return_value=[]):
                with self.assertRaisesRegex(ValueError, 'paired'):
                    panel.panel('UP')
                serial.return_value.__enter__.return_value.write.assert_not_called()

    def test_snapshot(self):
        with patch.object(service, 'ident', return_value=(123, 10, 11)), patch.object(
            service, 'read', side_effect=[bytes([12,11,2,0]), bytes(2)]
        ), patch.object(service, 'lcd', return_value=['test']*4):
            with self.assertRaisesRegex(ValueError, 'serial'):
                service.snapshot(None, 999)
            self.assertEqual(service.snapshot(None, 123)['constants_crc'], '0000000B')

    def test_no_false_success(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {'LOCALAPPDATA':d}):
            path = Path(d)/'SMLogix'/'logix.log'
            path.parent.mkdir()
            path.write_text('42 10:00 - Load project...\n42 10:00 - Загрузка. Порт.\n'
                            '43 10:00 - Тест связи с контроллером. Запрос информации с контроллера - ok.\n'
                            '42 10:01 - Сообщение:  Загрузка проекта. Код ошибки - 0x0\n'
                            '42 10:01 - Загрузка. Завершение.\n', encoding='utf-16le')
            r = service.report(42)
            self.assertEqual(r['stage'], 'port_only')
            self.assertTrue(r['finished'])
            self.assertFalse(r['transfer_confirmed'])

    def test_leds(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'led.psl'
            blocks = [dict(channel='DIN0',x=99400,y=99800),
                      dict(alias='inv',code=4,x=99900,y=100200),
                      dict(channel='LED0',x=100500,y=99800),
                      dict(channel='LED1',x=100500,y=100200)]
            links = [dict(source='DIN0:0',target='inv:0'),
                     dict(source='DIN0:0',target='LED0:0'),
                     dict(source='inv:1',target='LED1:0')]
            commands['create_pixel12_fbd'](str(p),blocks,links)
            report, model = load_model(p)
            self.assertIsNotNone(model,report)
            result = model.run([dict(inputs={'DIN0':x},cycles=2,
                                     expect={'LED0':x,'LED1':not x}) for x in (False,True)],[])
            self.assertTrue(result['passed'],result['failures'])


if __name__=='__main__':
    unittest.main()
