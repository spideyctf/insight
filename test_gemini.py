import google.generativeai as genai

def test_gemini():
    api_key = "REDACTED_GOOGLE_API_KEY"
    genai.configure(api_key=api_key)
    # Testing with gemini-1.5-flash-latest
    model = genai.GenerativeModel('gemini-1.5-flash-latest')
    try:
        response = model.generate_content("Explain this log: sudo session opened for user root")
        print(f"RESPONSE: {response.text}")
    except Exception as e:
        print(f"ERROR: {str(e)}")

if __name__ == "__main__":
    test_gemini()
