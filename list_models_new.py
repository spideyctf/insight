from google import genai

def list_models_new():
    api_key = "REDACTED_GOOGLE_API_KEY"
    client = genai.Client(api_key=api_key)
    try:
        print("Available models:")
        for m in client.models.list():
            print(f"Name: {m.name}, Methods: {m.supported_generation_methods}")
    except Exception as e:
        print(f"ERROR: {str(e)}")

if __name__ == "__main__":
    list_models_new()
