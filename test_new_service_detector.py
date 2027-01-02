from new_service_detector import score_row, analyse, SAMPLE

def test_temp_path_service_is_high():
    f = score_row(SAMPLE[0])
    assert f["severity"] == "HIGH" and "user-writable-path" in f["reasons"]

def test_vendor_service_is_low():
    assert score_row(SAMPLE[1])["severity"] == "LOW"

def test_lolbin_service_is_high():
    f = score_row({"host": "SRV-02", "user": "bob", "service": "HelperSvc",
                   "image_path": "rundll32 C:\\ProgramData\\helper.dll,Start"})
    assert f["severity"] == "HIGH" and "lolbin-launcher" in f["reasons"]

def test_analyse_puts_high_first():
    assert analyse(SAMPLE)[0]["severity"] == "HIGH"
