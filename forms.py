from flask_wtf import FlaskForm
from wtforms import StringField, IntegerField, SubmitField, PasswordField
from wtforms.validators import DataRequired, Length, Optional, Email, NumberRange, ValidationError

SQL_INJECTION_KEYWORDS = ['select', 'insert', 'update', 'delete', 'drop', '--', ';', '/*', '*/']


def no_sql_keywords(form, field):
    if field.data:
        lowered = str(field.data).lower()
        for kw in SQL_INJECTION_KEYWORDS:
            if kw in lowered:
                raise ValidationError('Invalid characters or SQL keywords detected.')


class PersonForm(FlaskForm):
    first_name = StringField('First name', validators=[DataRequired(), Length(min=2, max=50), no_sql_keywords])
    last_name = StringField('Last name', validators=[DataRequired(), Length(min=2, max=50), no_sql_keywords])
    age = IntegerField('Age', validators=[Optional(), NumberRange(min=1, max=120)])
    email = StringField('Email', validators=[Optional(), Email(), Length(max=120)])
    submit = SubmitField('Submit')


class RegisterForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=50), no_sql_keywords])
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8)])
    submit = SubmitField('Register')
