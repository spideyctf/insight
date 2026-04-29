from google import genai

def test_new_gemini():
    api_key = "REDACTED_GOOGLE_API_KEY"
    client = genai.Client(api_key=api_key)
    try:
        response = client.models.generate_content(
            model='gemini-2.0-flash',
            contents="Explain this log: sudo session opened for user root"
        )
        print(f"RESPONSE: {response.text}")
    except Exception as e:
        print(f"ERROR: {str(e)}")

if __name__ == "__main__":
    test_new_gemini()
