@echo off
rem Запуск netadmin без указания полного пути к Python (если python есть в PATH)
python "%~dp0netadmin.py" %*
