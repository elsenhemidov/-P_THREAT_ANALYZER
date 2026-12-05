# IP Threat Analyzer

Python/Tkinter əsaslı tədris layihəsi:
- Log faylından IPv4/IPv6 ünvanlarını çıxarır.
- Uğursuz giriş cəhdlərini sayır.
- Sadə, izah edilə bilən risk balı hesablayır.
- İstəyə bağlı VirusTotal API v3 ilə public IP reputasiyasını yoxlayır.
- Nəticələri PDF hesabatına çevirir.

## 1. Tələblər
- Python 3.10 və ya daha yeni versiya.
- Windows-da Python quraşdırılarkən "Add Python to PATH" seçilməlidir.
- PDF yaratmaq üçün ReportLab kitabxanası.

## 2. Quraşdırma (PowerShell)
PowerShell-də bu qovluğa keçin:
```powershell
cd "IP_Threat_Analyzer"
```
Sonra:
```powershell
py -m pip install -r requirements.txt
```

## 3. Proqramı işə salmaq
```powershell
py main.py
```
Qrafik interfeys açılacaq. "Nümunə logu yüklə" düyməsi ilə sınaq məlumatlarını yükləyib analiz edə bilərsiniz.

## 4. Öz log faylınızı analiz etmək
"Log faylı seç" düyməsinə klikləyin, `.log` və ya `.txt` faylını seçin, sonra "Analizi başlat" düyməsinə basın.

## 5. VirusTotal inteqrasiyası
VirusTotal hesabınızdan API açarı əldə edin. Açarı proqramdakı VirusTotal API açarı sahəsinə daxil edin və "VirusTotal yoxlaması" düyməsinə basın.
- API açarı olmadan log analizi və lokal risk hesablanması işləyir.
- VirusTotal üçün internet bağlantısı lazımdır.
- Public olmayan (məsələn, private) IP-lər VirusTotal-a göndərilmir.
- Pulsuz API planında sorğu limiti ola bilər. Çox IP olduqda limit xətası görünə bilər.
- API açarını başqaları ilə paylaşmayın.

## 6. Risk balının hesablanması
Bu proqramda tədris məqsədli nümunəvi model istifadə olunur:
- Uğursuz giriş sayı seçilmiş həddə çatdıqda +30 bal.
- Uğursuz giriş sayı həddin iki mislinə çatdıqda +40 bal.
- VirusTotal-da ən azı bir zərərli aşkarlanma varsa +50 bal.
- Əks halda, VirusTotal şübhəli aşkarlanma göstərirsə +25 bal.
- Maksimum bal 100-dür.
- 0–29: AŞAĞI; 30–59: ORTA; 60–100: YÜKSƏK.

Bu ballar rəsmi standart deyil; layihə üçün hazırlanmış sadə qaydalardır. Təkcə uğursuz girişlər hücumun qəti sübutu sayılmır.

## 7. Nümunə log haqqında
`sample_auth.log` yalnız nümayiş/test üçündür. İçindəki IP-lərdən `192.168.1.0/24` private, `203.0.113.0/24` və `198.51.100.0/24` sənədləşdirmə üçün ayrılmış test diapazonlarıdır. Digər IP-lər də nümunə məlumat kimi daxil edilib; real insident sübutu deyil.

## 8. Qeydlər
- Proqram log faylını dəyişdirmir; yalnız oxuyur.
- VirusTotal yoxlaması yalnız istifadəçi düyməni basdıqda aparılır.
- IP geolokasiyası dəqiq şəxsi ünvan demək deyil.
- İstehsalat mühitində bu prototip əlavə autentifikasiya, audit, məxfilik və səhv idarəetməsi tədbirləri ilə genişləndirilməlidir.
