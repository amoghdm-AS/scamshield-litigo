"""
ScamShield Streamlit UI
-----------------------
Presentation layer only — NO scam detection logic lives in this file.
All analysis is delegated to `detector.py`, optional link reputation to
`virustotal.py`, speech-to-text / text-to-speech to `voice.py`, and all text
strings to `translations.py`.

Privacy guarantee:
Audio is sent to Google for transcription and speech generation. ScamShield
never stores or logs audio, transcripts, messages, QR photos, or complaint
details.
"""

from __future__ import annotations

import cv2
import numpy as np
import streamlit as st
from PIL import Image

from detector import analyze_message, parse_upi_uri
from ocr import extract_text, is_available as is_ocr_available
from translations import get_text
from virustotal import is_virustotal_configured, lookup_url
from voice import speak, transcribe_audio

st.set_page_config(
    page_title="ScamShield",
    page_icon="🛡️",
    layout="centered",
)

# Large, readable typography and accessible buttons for elderly users
st.markdown(
    """
    <style>
    html, body, [class*="css"] {
        font-size: 18px;
    }
    .stButton > button {
        font-size: 1.08rem;
        padding: 0.65rem 1.4rem;
        font-weight: 600;
        border-radius: 0.5rem;
    }
    textarea, input {
        font-size: 1rem !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def decode_qr_image(uploaded_file) -> str | None:
    """
    Decode a QR code from an uploaded image using OpenCV's QRCodeDetector.
    If the first pass fails (e.g. blurry or small screenshot), retry after
    converting to grayscale and upscaling 2x.
    """
    pil_image = Image.open(uploaded_file).convert("RGB")
    rgb_array = np.array(pil_image)
    bgr_image = cv2.cvtColor(rgb_array, cv2.COLOR_RGB2BGR)

    qr_detector = cv2.QRCodeDetector()
    data, _, _ = qr_detector.detectAndDecode(bgr_image)
    if data:
        return data.strip()

    gray = cv2.cvtColor(bgr_image, cv2.COLOR_BGR2GRAY)
    upscaled = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
    data_retry, _, _ = qr_detector.detectAndDecode(upscaled)
    if data_retry:
        return data_retry.strip()

    return None


def _render_tts_button(label: str, text_to_speak: str, lang_code: str, t: dict, key: str) -> None:
    """Render an accessible Listen button that plays gTTS audio or fails softly."""
    if st.button(label, key=key):
        audio_bytes = speak(text_to_speak, lang=lang_code)
        if audio_bytes:
            st.audio(audio_bytes, format="audio/mp3", autoplay=True)
        else:
            st.info(t["tts_unavailable"])


def _build_verdict_speech(result: dict, t: dict) -> str:
    """Build a clear, natural spoken summary of the verdict and its reasons."""
    verdict_text = t["verdicts"][result["verdict"]]
    if result["reasons"]:
        reason_texts = [t["reasons"].get(k, k) for k in result["reasons"]]
        return f"{verdict_text} " + " ".join(reason_texts)
    return f"{verdict_text} {t['message_tab']['no_reasons']}"


def _build_qr_spoken_summary(qr_info: dict, lang_code: str, t: dict) -> str:
    """
    Build a natural spoken sentence from parsed QR fields (never reading the
    raw `upi://` payload aloud).
    """
    if not qr_info["is_upi"]:
        if qr_info.get("urls"):
            return t["qr_tab"]["spoken_non_upi_link"]
        return t["qr_tab"]["spoken_non_upi_text"]

    at_word = " ಅಟ್ " if lang_code == "kn" else " at "
    pa_spoken = (qr_info["pa"] or t["qr_tab"]["not_provided"]).replace("@", at_word)
    pn_spoken = qr_info["pn"] or t["qr_tab"]["spoken_unknown_name"]
    amount_part = (
        t["qr_tab"]["spoken_amount_part"].format(am=qr_info["am"])
        if qr_info["am"]
        else ""
    )
    return t["qr_tab"]["spoken_upi_template"].format(
        pn=pn_spoken,
        pa=pa_spoken,
        amount_part=amount_part,
    )


def _render_analysis_result(result: dict, lang_code: str, t: dict, key_prefix: str) -> None:
    """Render verdict banner, score, reasons, URLs/VT, and Listen button."""
    verdict = result["verdict"]
    verdict_text = t["verdicts"][verdict]

    if verdict == "Likely Scam":
        st.error(f"🚨 {verdict_text}")
    elif verdict == "Suspicious":
        st.warning(f"⚠️ {verdict_text}")
    else:
        st.success(f"✅ {verdict_text}")

    _render_tts_button(
        t["listen_verdict_btn"],
        _build_verdict_speech(result, t),
        lang_code,
        t,
        key=f"{key_prefix}_listen_verdict",
    )

    st.metric(t["message_tab"]["score_label"], result["score"])

    if result["reasons"]:
        st.markdown(f"**{t['message_tab']['reasons_header']}**")
        for key in result["reasons"]:
            explanation = t["reasons"].get(key, key)
            st.markdown(f"- {explanation}")
    else:
        st.info(t["message_tab"]["no_reasons"])

    if result["urls"]:
        st.markdown(f"**{t['message_tab']['urls_header']}**")
        vt_enabled = is_virustotal_configured()
        for url in result["urls"]:
            st.code(url, language=None)
            if vt_enabled:
                vt = lookup_url(url)
                if vt is None:
                    st.caption(t["message_tab"]["vt_unavailable"])
                else:
                    flagged = vt["malicious"] + vt["suspicious"]
                    if flagged > 0:
                        st.error(
                            t["message_tab"]["vt_flagged"].format(
                                flagged=flagged, total=vt["total_engines"]
                            )
                        )
                    else:
                        st.info(
                            t["message_tab"]["vt_clean"].format(
                                total=vt["total_engines"]
                            )
                        )


# ---------------------------------------------------------------------------
# Sidebar: Language Toggle & Privacy / VirusTotal Status
# ---------------------------------------------------------------------------
with st.sidebar:
    lang_choice = st.radio(
        "Language / ಭಾಷೆ",
        options=["English", "ಕನ್ನಡ"],
        index=0,
    )
    lang_code = "kn" if lang_choice == "ಕನ್ನಡ" else "en"
    t = get_text(lang_code)

    st.divider()
    st.info(t["privacy_notice"])
    if is_virustotal_configured():
        st.success(t["vt_status_on"])
    else:
        st.caption(t["vt_status_off"])

# ---------------------------------------------------------------------------
# Main Header & Tabs (Call tab first for elderly users)
# ---------------------------------------------------------------------------
st.title(f"🛡️ {t['app_title']}")
st.write(t["app_subtitle"])

tab_call, tab_msg, tab_qr, tab_help = st.tabs(
    [
        t["tabs"]["call"],
        t["tabs"]["message"],
        t["tabs"]["qr"],
        t["tabs"]["help"],
    ]
)

# ---------------------------------------------------------------------------
# Tab 1: Describe a Call
# ---------------------------------------------------------------------------
with tab_call:
    st.subheader(t["call_tab"]["header"])
    _render_tts_button(
        t["listen_instructions_btn"],
        t["call_tab"]["instructions"],
        lang_code,
        t,
        key="call_listen_instr",
    )

    audio_val = st.audio_input(t["call_tab"]["mic_label"], key="call_audio_input")
    if audio_val is not None:
        audio_bytes = audio_val.getvalue()
        audio_sig = (len(audio_bytes), audio_bytes[:64], lang_code)
        if st.session_state.get("last_audio_sig") != audio_sig:
            st.session_state["last_audio_sig"] = audio_sig
            with st.spinner(t["call_tab"]["transcribing"]):
                transcript = transcribe_audio(audio_bytes, lang=lang_code)
            if transcript:
                st.session_state["call_transcript"] = transcript
                st.session_state["call_mic_failed"] = False
            else:
                st.session_state["call_mic_failed"] = True

    if st.session_state.get("call_mic_failed"):
        st.warning(t["call_tab"]["mic_retry"])

    call_text = st.text_area(
        t["call_tab"]["transcript_label"],
        placeholder=t["call_tab"]["transcript_placeholder"],
        height=140,
        key="call_transcript",
    )

    if st.button(t["call_tab"]["analyze_btn"], type="primary", key="check_call_btn"):
        if not call_text.strip():
            st.warning(t["call_tab"]["empty_warning"])
            st.session_state.pop("call_result", None)
        else:
            st.session_state["call_result"] = analyze_message(call_text)

    if "call_result" in st.session_state:
        _render_analysis_result(
            st.session_state["call_result"], lang_code, t, key_prefix="call"
        )

# ---------------------------------------------------------------------------
# Tab 2: Check a Message (Paste or Upload Screenshot)
# ---------------------------------------------------------------------------
with tab_msg:
    st.subheader(t["message_tab"]["header"])
    _render_tts_button(
        t["listen_instructions_btn"],
        t["message_tab"]["instructions"],
        lang_code,
        t,
        key="msg_listen_instr",
    )

    uploaded_ss = st.file_uploader(
        t["message_tab"]["screenshot_label"],
        type=["png", "jpg", "jpeg", "webp"],
        key="msg_screenshot_uploader",
    )

    if uploaded_ss is not None:
        st.image(uploaded_ss, width=280)
        ocr_status = is_ocr_available()
        if not ocr_status["available"] or not ocr_status["has_kan"]:
            st.info(t["message_tab"]["ocr_unavailable"])
        else:
            ss_id = getattr(uploaded_ss, "file_id", None) or (
                uploaded_ss.name,
                uploaded_ss.size,
            )
            if st.session_state.get("last_ocr_file_id") != ss_id:
                st.session_state["last_ocr_file_id"] = ss_id
                uploaded_ss.seek(0)
                with st.spinner(t["message_tab"]["ocr_running"]):
                    extracted = extract_text(uploaded_ss.read(), lang="kan+eng")
                if extracted:
                    st.session_state["msg_input_area"] = extracted
                    st.session_state["msg_ocr_failed"] = False
                else:
                    st.session_state["msg_ocr_failed"] = True

        if st.session_state.get("msg_ocr_failed"):
            st.warning(t["message_tab"]["ocr_failed"])

    user_msg = st.text_area(
        t["message_tab"]["input_label"],
        placeholder=t["message_tab"]["input_placeholder"],
        height=160,
        key="msg_input_area",
    )

    col_check, col_read = st.columns(2)
    with col_check:
        check_clicked = st.button(
            t["message_tab"]["check_btn"], type="primary", key="check_msg_btn"
        )
    with col_read:
        if user_msg.strip():
            _render_tts_button(
                t["listen_message_btn"],
                user_msg.strip(),
                lang_code,
                t,
                key="msg_listen_extracted",
            )

    if check_clicked:
        if not user_msg.strip():
            st.warning(t["message_tab"]["empty_warning"])
            st.session_state.pop("msg_result", None)
        else:
            st.session_state["msg_result"] = analyze_message(user_msg)

    if "msg_result" in st.session_state:
        _render_analysis_result(
            st.session_state["msg_result"], lang_code, t, key_prefix="msg"
        )

# ---------------------------------------------------------------------------
# Tab 3: Verify UPI QR Code
# ---------------------------------------------------------------------------
with tab_qr:
    st.subheader(t["qr_tab"]["header"])
    _render_tts_button(
        t["listen_instructions_btn"],
        t["qr_tab"]["instructions"],
        lang_code,
        t,
        key="qr_listen_instr",
    )

    expect_business = st.checkbox(
        t["qr_tab"]["business_checkbox"],
        value=False,
        key="expect_business_chk",
    )
    uploaded_qr = st.file_uploader(
        t["qr_tab"]["upload_label"],
        type=["png", "jpg", "jpeg", "webp"],
        key="qr_uploader",
    )

    if uploaded_qr is not None:
        st.image(uploaded_qr, width=240)
        uploaded_qr.seek(0)
        payload = decode_qr_image(uploaded_qr)

        if not payload:
            st.error(t["qr_tab"]["decode_error"])
            _render_tts_button(
                t["listen_verdict_btn"],
                t["qr_tab"]["decode_error"],
                lang_code,
                t,
                key="qr_listen_decode_err",
            )
        else:
            qr_info = parse_upi_uri(payload, expect_business=expect_business)

            if qr_info["is_upi"]:
                st.success(t["qr_tab"]["upi_detected"])
                col1, col2 = st.columns(2)
                with col1:
                    st.markdown(
                        f"**{t['qr_tab']['pa_label']}:** `{qr_info['pa'] or t['qr_tab']['not_provided']}`"
                    )
                    st.markdown(
                        f"**{t['qr_tab']['pn_label']}:** {qr_info['pn'] or t['qr_tab']['not_provided']}"
                    )
                with col2:
                    st.markdown(
                        f"**{t['qr_tab']['am_label']}:** {qr_info['am'] or t['qr_tab']['not_provided']}"
                    )
                    st.markdown(
                        f"**{t['qr_tab']['tn_label']}:** {qr_info['tn'] or t['qr_tab']['not_provided']}"
                    )
            else:
                st.warning(t["qr_tab"]["non_upi_detected"])
                st.markdown(f"**{t['qr_tab']['raw_label']}**")
                st.code(qr_info["raw"], language=None)

            # Speak natural sentence from parsed fields (not raw QR payload)
            spoken_qr_details = _build_qr_spoken_summary(qr_info, lang_code, t)
            _render_tts_button(
                t["listen_qr_btn"],
                spoken_qr_details,
                lang_code,
                t,
                key="qr_listen_details",
            )

            if qr_info["warnings"]:
                st.markdown(f"**{t['qr_tab']['warnings_header']}**")
                warning_texts = []
                for w_key in qr_info["warnings"]:
                    w_text = t["reasons"].get(w_key, w_key)
                    warning_texts.append(w_text)
                    st.warning(w_text)
                _render_tts_button(
                    t["listen_verdict_btn"],
                    " ".join(warning_texts),
                    lang_code,
                    t,
                    key="qr_listen_warnings",
                )
            else:
                st.info(t["qr_tab"]["no_warnings"])
                _render_tts_button(
                    t["listen_verdict_btn"],
                    f"{spoken_qr_details} {t['qr_tab']['no_warnings']}",
                    lang_code,
                    t,
                    key="qr_listen_safe",
                )

# ---------------------------------------------------------------------------
# Tab 4: I Got Scammed
# ---------------------------------------------------------------------------
with tab_help:
    st.subheader(t["help_tab"]["header"])
    _render_tts_button(
        t["listen_instructions_btn"],
        t["help_tab"]["instructions"],
        lang_code,
        t,
        key="help_listen_instr",
    )

    st.markdown(f"**{t['help_tab']['steps_header']}**")
    for step in t["help_tab"]["steps"]:
        st.markdown(step)

    st.divider()
    st.subheader(t["help_tab"]["form_header"])

    with st.form("complaint_form"):
        c_name = st.text_input(t["help_tab"]["name_label"])
        c_datetime = st.text_input(
            t["help_tab"]["datetime_label"], placeholder="e.g. 11 Dec 2026, 4:30 PM"
        )
        c_amount = st.text_input(t["help_tab"]["amount_label"], placeholder="e.g. 5000")
        c_utr = st.text_input(t["help_tab"]["utr_label"], placeholder="e.g. 434512349876")
        c_desc = st.text_area(t["help_tab"]["desc_label"], height=100)
        submitted = st.form_submit_button(t["help_tab"]["generate_btn"], type="primary")

    if submitted:
        summary = t["help_tab"]["summary_template"].format(
            name=c_name or "-",
            datetime=c_datetime or "-",
            amount=c_amount or "-",
            utr=c_utr or "-",
            desc=c_desc or "-",
        )
        st.markdown(f"**{t['help_tab']['summary_header']}**")
        st.code(summary, language=None)
