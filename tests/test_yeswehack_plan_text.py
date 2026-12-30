import unittest
from nightshield import ui_text

class YesWeHackPlanTextTests(unittest.TestCase):
    def test_every_non_back_menu_item_has_plan(self):
        ids = {row[0] for row in ui_text.YESWEHACK if row[0] != "0"}
        self.assertEqual(ids, set(ui_text.YESWEHACK_DETAILS))
        for choice in ids:
            with self.subTest(choice=choice):
                lines = ui_text.yeswehack_plan(choice)
                self.assertEqual(len(lines), 6)
                for label, value in zip(("MODUL:", "DESKRIPSI:", "KEGUNAAN:", "IMPACT / OUTPUT:", "LANGKAH:", "VERIFIKASI / BATAS KESIMPULAN:"), lines):
                    self.assertTrue(value.startswith(label))
                    self.assertTrue(value[len(label):].strip())

    def test_action_specific_steps(self):
        for choice, action, fragment in (
            ("1", "gui", "tidak meneruskan target"),
            ("2", "import", "ekspor lokal"),
            ("3", "import", "ekspor lokal"),
            ("4", "import", "ekspor lokal"),
            ("5", "artifact", "hitung digest"),
            ("6", "artifact", "hitung digest"),
            ("7", "import", "ekspor lokal"),
            ("8", "status", "tanpa meluncurkan"),
            ("9", "approval", "konfirmasi operator"),
        ):
            with self.subTest(choice=choice, action=action):
                self.assertIn(fragment, ui_text.yeswehack_plan(choice, action)[4])

if __name__ == "__main__":
    unittest.main()
