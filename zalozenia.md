# Instrukcja Realizacji Projektu: AI-Driven DevSecOps

Zadaniem Waszego zespołu jest wygenerowanie, zabezpieczenie i przygotowanie do wdrożenia chmurowego przydzielonej mikrousługi webowej. W ramach projektu pełnicie naprzemiennie role Programistów (Dev), Inżynierów Bezpieczeństwa (Sec) oraz Inżynierów Chmurowych (Ops), wykorzystując modele LLM jako asystentów na każdym etapie prac.

## Faza 1: DEV (Generowanie Kodu)

- Wykorzystajcie wybrane narzędzie AI (np. ChatGPT, Gemini, Claude), aby wygenerować działający kod backendu (np. w Python/FastAPI, Node.js/Express lub PHP) dla Waszego scenariusza.
- Zadbajcie o to, aby aplikacja realizowała podstawową logikę biznesową i posiadała komunikację z bazą danych (np. SQLite dla uproszczenia testów).
- Celowo poproście AI o szybki kod (Draft/MVP), aby pozostawić przestrzeń na luki bezpieczeństwa. Udowodnijcie, że kod się uruchamia i realizuje swoje funkcje.

## Faza 2: SEC (Audyt i Remediacja z AI)

- Zmieńcie rolę i stwórzcie z AI „Wirtualnego Red Teamera”. Przeprowadźcie statyczną analizę wygenerowanego kodu (SAST), prosząc o wskazanie luk z listy OWASP Top 10.
- Zweryfikujcie poprawność wykrytych podatności (Threat Modeling) dla Waszego konkretnego wektora ataku opisanego w scenariuszu.
- Wykorzystajcie AI do naprawienia kodu (np. wdrożenie parametryzacji zapytań SQL, sanityzacji wejścia, ukrycia ścieżek). Sprawdźcie, czy połatana aplikacja nadal poprawnie funkcjonuje.

## Faza 3: OPS (Infrastruktura i Automatyzacja)

- Aplikacja musi działać w chmurze. Zaprojektujcie bezpieczny plik `Dockerfile` (wymagane m.in. zasada *rootless*, *multi-stage build*, okrojony obraz bazowy).
- Wygenerujcie z AI definicję potoku wdrożeniowego CI/CD (np. plik YAML dla GitHub Actions lub GitLab CI), który przed zbudowaniem obrazu automatycznie uruchomi narzędzia skanujące (np. Semgrep, Trivy).
- Zaprojektujcie logiczną architekturę sieciową dla Waszego rozwiązania.

## Efekt Końcowy (Wymagane Dokumenty Zaliczeniowe)

Każdy zespół musi oddać repozytorium kodu (lub paczkę plików) zawierające następujące elementy:

1. **Działający, bezpieczny kod aplikacji:** Finalna wersja kodu połatana w Fazie 2.
2. **Bezpieczny Dockerfile:** Zgodny z chmurowymi praktykami *least privilege*.
3. **Pipeline CI/CD (.yaml):** Kod potoku automatyzującego skanowanie i budowanie.
4. **Raport Architektoniczny DevSecOps (Dokumentacja w formacie Markdown lub PDF), zawierający:**
   - *Sekcję Sec:* Zestawienie luk wykrytych w Fazie 1, opis wektorów ataku oraz wyjaśnienie, jakich mechanizmów użyto do ich naprawy.
   - *Sekcję Ops:* Opis docelowego środowiska chmurowego (np. zarysowanie podsieci prywatnych/publicznych, zastosowanie WAF, sposób zarządzania zmiennymi środowiskowymi i sekretami w chmurze).

---

## Scenariusz 3: Wewnętrzny Komunikator (Corporate Chat)

- **Funkcja:** Prosty czat tekstowy dla pracowników z podziałem na pokoje projektowe.
- **Kluczowe wektory ataku (Focus SEC):** Ataki typu Cross-Site Scripting (XSS) – wstrzykiwanie złośliwego kodu JavaScript do wiadomości, który wykona się w przeglądarkach innych pracowników. Bezpieczna sanityzacja wejścia i wyjścia.