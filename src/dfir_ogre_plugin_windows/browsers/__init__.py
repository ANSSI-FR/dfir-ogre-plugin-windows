"""Windows browser artifact parsers."""

from .chrome_extension import ChromeExtension as ChromeExtension
from .firefox_extension import FirefoxExtension as FirefoxExtension
from .ie_antiphishing import RegAntifishingFile as RegAntifishingFile
from .ie_webcache import IeWebCache as IeWebCache
from .sessions import ChromeSession as ChromeSession
from .sessions import FirefoxSession as FirefoxSession
