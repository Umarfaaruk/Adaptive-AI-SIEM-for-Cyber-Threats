from django import forms


class LogForm(forms.Form):
    log_text = forms.CharField(
        label="Security log",
        max_length=5000,
        widget=forms.Textarea(
            attrs={
                "rows": 6,
                "placeholder": "Failed password for root from 203.0.113.9 port 4022 ssh2",
            }
        ),
    )
