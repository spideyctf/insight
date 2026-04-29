import google.generativeai as genai

def list_models():
    api_key = "REDACTED_GOOGLE_API_KEY"
    genai.configure(api_key=api_key)
    try:
        print("Available models:")
        for m in genai.list_models():
            if 'generateContent' in m.supported_generation_methods:
                print(m.name)
    except Exception as e:
        print(f"ERROR: {str(e)}")

if __name__ == "__main__":
    list_models()
